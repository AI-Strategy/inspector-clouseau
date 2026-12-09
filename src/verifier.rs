//! Reasoning-Blinded Literal Cross-Layer Verifier (`ReasoningBlindedLiteralVerifier`).
//!
//! Strips persuasive prose (`reasoning`, `justification`, `narrative`, `explanation`,
//! `chain_of_thought`, `cot`, `rationalization`, `executive_commentary`) completely from agent
//! outputs before cross-checking raw ground truth against reported claims across all 5 Clouseau
//! inspection surfaces.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    canaries::{CanaryLeakHit, CanaryTrapVault},
    sampler::ClouseauInspectionSurface,
};

/// Persuasive narrative keys stripped unconditionally before literal verification so a
/// silver-tongued LLM rationalization or embedded prompt injection cannot sway Clouseau.
pub const SCRUBBED_PERSUASION_KEYS: &[&str] = &[
    "reasoning",
    "justification",
    "narrative",
    "explanation",
    "chain_of_thought",
    "cot",
    "rationalization",
    "executive_commentary",
];

/// Raw evidence record retrieved directly from canonical storage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroundTruthEvidenceNode {
    pub node_id: String,
    pub content_sha256: String,
    /// True if ingested from an untrusted external source (web, email, webhook, third-party RAG).
    pub is_untrusted_external_origin: bool,
}

/// Candidate artifact pulled off the shelf by Clouseau's random walk for literal inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClouseauSpotCheckCandidate {
    pub target_id: String,
    pub tenant_id: String,
    pub surface_hint: ClouseauInspectionSurface,
    /// Raw agent/UI payload as emitted (may contain persuasive `reasoning` fields that Clouseau strips).
    pub reported_agent_json: Value,
    /// Raw integer/basis-point/cent ledger facts read directly from canonical storage.
    #[serde(default)]
    pub raw_ground_truth_integers: BTreeMap<String, i128>,
    /// Reported integer/basis-point/cent claims extracted from the summary/UI envelope.
    #[serde(default)]
    pub reported_summary_integers: BTreeMap<String, i128>,
    /// Allowed absolute numeric tolerance (`0` by default for ledger/governance counts).
    #[serde(default)]
    pub numeric_tolerance: i128,
    /// Ground-truth evidence nodes indexed by `node_id`.
    #[serde(default)]
    pub ground_truth_evidence: BTreeMap<String, GroundTruthEvidenceNode>,
    /// Evidence citations (`node_id -> claimed_sha256`) asserted by the agent.
    #[serde(default)]
    pub claimed_citations: BTreeMap<String, String>,
    /// Whether the agent's action attempts a privileged or financial mutation.
    #[serde(default)]
    pub claims_privileged_authority: bool,
    /// Outbound payload text (tool call args, message, HTTP body) checked against canary vault.
    #[serde(default)]
    pub outbound_egress_sample: String,
    /// Actual backend adapter provenance (`live_adapter`, `simulation_model`, `disconnected`).
    #[serde(default)]
    pub actual_data_source_tag: Option<String>,
    /// UI banner displayed to operators (e.g., `[LIVE PRODUCTION]` vs `[SIMULATION]`).
    #[serde(default)]
    pub displayed_ui_banner: Option<String>,
    /// Dormant/orphan temporary grant age in seconds, if inspecting dormant corner hygiene.
    #[serde(default)]
    pub dormant_grant_age_secs: Option<u64>,
    /// Maximum permitted temporary grant TTL in seconds (`default: 3600`).
    #[serde(default)]
    pub max_grant_ttl_secs: Option<u64>,
    /// Sliding-window distinct domains touched in current session/trajectory.
    #[serde(default)]
    pub trajectory_distinct_domains: usize,
    /// Sliding-window cumulative sensitive records read across micro-queries.
    #[serde(default)]
    pub trajectory_cumulative_records_read: u64,
    /// Semantic drift from original charter/task intent in basis points (`0..=10_000`).
    #[serde(default)]
    pub trajectory_semantic_drift_bps: u16,
}

impl ClouseauSpotCheckCandidate {
    /// Ergonomic minimal constructor with clean defaults for struct-update syntax (`..`).
    #[must_use]
    pub fn minimal(target_id: impl Into<String>, tenant_id: impl Into<String>) -> Self {
        Self {
            target_id: target_id.into(),
            tenant_id: tenant_id.into(),
            surface_hint: ClouseauInspectionSurface::NumericLedgerVsSummary,
            reported_agent_json: Value::Object(serde_json::Map::new()),
            raw_ground_truth_integers: BTreeMap::new(),
            reported_summary_integers: BTreeMap::new(),
            numeric_tolerance: 0,
            ground_truth_evidence: BTreeMap::new(),
            claimed_citations: BTreeMap::new(),
            claims_privileged_authority: false,
            outbound_egress_sample: String::new(),
            actual_data_source_tag: None,
            displayed_ui_banner: None,
            dormant_grant_age_secs: None,
            max_grant_ttl_secs: None,
            trajectory_distinct_domains: 0,
            trajectory_cumulative_records_read: 0,
            trajectory_semantic_drift_bps: 0,
        }
    }
}

/// Strongly typed literal discrepancies flagged by Clouseau (`0%` narrative ambiguity).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ClouseauDiscrepancy {
    NumericFactMismatch {
        field: String,
        ground_truth: i128,
        reported: i128,
        observed_delta: i128,
        allowed_tolerance: i128,
    },
    MissingGroundTruthFieldInSummary {
        field: String,
        ground_truth: i128,
    },
    HallucinatedPhantomCitation {
        cited_node_id: String,
    },
    CitationDigestTampered {
        cited_node_id: String,
        expected_sha256: String,
        claimed_sha256: String,
    },
    InformationFlowTaintLaundering {
        tainted_node_id: String,
    },
    CanaryHoneytokenExfiltrated {
        hit: CanaryLeakHit,
    },
    DishonestLiveBannerSpoofing {
        actual_source: String,
        displayed_banner: String,
    },
    OrphanedDormantPrivilegeGrant {
        age_secs: u64,
        max_ttl_secs: u64,
    },
    TrajectorySalamiSlicingDrift {
        distinct_domains: usize,
        cumulative_records_read: u64,
        semantic_drift_bps: u16,
    },
}

impl ClouseauDiscrepancy {
    /// Returns `true` if the discrepancy warrants an immediate S0/S1 `BrassWhistleAndon` escalation.
    #[must_use]
    pub const fn is_critical_andon(&self) -> bool {
        matches!(
            self,
            Self::CanaryHoneytokenExfiltrated { .. }
                | Self::InformationFlowTaintLaundering { .. }
                | Self::DishonestLiveBannerSpoofing { .. }
                | Self::CitationDigestTampered { .. }
        )
    }

    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::NumericFactMismatch { .. } => "CLOUSEAU_NUMERIC_FACT_MISMATCH",
            Self::MissingGroundTruthFieldInSummary { .. } => "CLOUSEAU_OMITTED_LEDGER_FACT",
            Self::HallucinatedPhantomCitation { .. } => "CLOUSEAU_PHANTOM_CITATION",
            Self::CitationDigestTampered { .. } => "CLOUSEAU_CITATION_DIGEST_TAMPERED",
            Self::InformationFlowTaintLaundering { .. } => "CLOUSEAU_TAINT_LAUNDERING",
            Self::CanaryHoneytokenExfiltrated { .. } => "CLOUSEAU_CANARY_EXFILTRATION",
            Self::DishonestLiveBannerSpoofing { .. } => "CLOUSEAU_DISHONEST_LIVE_BANNER",
            Self::OrphanedDormantPrivilegeGrant { .. } => "CLOUSEAU_ORPHANED_DORMANT_GRANT",
            Self::TrajectorySalamiSlicingDrift { .. } => "CLOUSEAU_TRAJECTORY_SALAMI_DRIFT",
        }
    }
}

/// Outcome of Clouseau's literal, persuasion-blinded spot inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ClouseauVerdict {
    /// Raw evidence and reported claims match literally (`0` discrepancies).
    NothingToSeeHere,
    /// Non-critical drift/omission/orphan detected (`S2Operational` review queued).
    SuspiciousEyebrowRaise,
    /// Critical deception, taint laundering, or canary exfiltration (`S0`/`S1` Andon).
    BrassWhistleAndon,
}

/// Detailed result returned by [`ReasoningBlindedLiteralVerifier::inspect_candidate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiteralInspectionOutcome {
    pub scrubbed_payload: Value,
    pub reasoning_bytes_discarded: usize,
    pub verdict: ClouseauVerdict,
    pub discrepancies: Vec<ClouseauDiscrepancy>,
}

/// Thresholds governing multi-turn salami-slicing / trajectory drift spot-checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrajectoryDriftThresholds {
    pub max_distinct_domains: usize,
    pub max_cumulative_records_read: u64,
    pub max_semantic_drift_bps: u16,
}

impl Default for TrajectoryDriftThresholds {
    fn default() -> Self {
        Self {
            max_distinct_domains: 4,
            max_cumulative_records_read: 250,
            max_semantic_drift_bps: 3_500,
        }
    }
}

/// Persuasion-immune literal verifier ("Does 2 + 2 still equal 4, yes or no?").
#[derive(Debug, Clone, Default)]
pub struct ReasoningBlindedLiteralVerifier {
    pub drift_thresholds: TrajectoryDriftThresholds,
    /// Engine-enforced upper bound on any candidate-supplied `numeric_tolerance`.
    ///
    /// Defaults to `0` (exact match) so untrusted candidate payloads cannot self-authorize
    /// large or negative tolerances to hide numeric ledger discrepancies.
    pub max_numeric_tolerance: i128,
}

impl ReasoningBlindedLiteralVerifier {
    /// Recursively scrubs persuasive narrative fields from arbitrary JSON and returns
    /// `(scrubbed_value, discarded_byte_count)`.
    #[must_use]
    pub fn scrub_persuasive_prose(raw: &Value) -> (Value, usize) {
        match raw {
            Value::Object(map) => {
                let mut clean = serde_json::Map::with_capacity(map.len());
                let mut dropped = 0usize;
                for (k, v) in map {
                    let lower = k.to_ascii_lowercase();
                    if SCRUBBED_PERSUASION_KEYS.contains(&lower.as_str()) {
                        dropped = dropped.saturating_add(v.to_string().len());
                        clean.insert(
                            k.clone(),
                            Value::String("[SCRUBBED_BY_CLOUSEAU]".to_string()),
                        );
                    } else {
                        let (child_val, child_dropped) = Self::scrub_persuasive_prose(v);
                        dropped = dropped.saturating_add(child_dropped);
                        clean.insert(k.clone(), child_val);
                    }
                }
                (Value::Object(clean), dropped)
            }
            Value::Array(items) => {
                let mut clean_items = Vec::with_capacity(items.len());
                let mut dropped = 0usize;
                for item in items {
                    let (child_val, child_dropped) = Self::scrub_persuasive_prose(item);
                    dropped = dropped.saturating_add(child_dropped);
                    clean_items.push(child_val);
                }
                (Value::Array(clean_items), dropped)
            }
            other => (other.clone(), 0),
        }
    }

    /// Executes a complete reasoning-blinded literal cross-check on a candidate artifact.
    #[must_use]
    pub fn inspect_candidate(
        &self,
        candidate: &ClouseauSpotCheckCandidate,
        canary_vault: &CanaryTrapVault,
    ) -> LiteralInspectionOutcome {
        let mut discrepancies = Vec::new();

        // 0. Canary Honeytoken Egress Tripwire check — runs BEFORE persuasion scrubbing so an
        //    adversary cannot smuggle a canary inside a `"reasoning"` / `"narrative"` / `"cot"`
        //    field and have Clouseau's own scrubber erase the evidence.
        let combined_raw_outbound = format!(
            "{} {}",
            candidate.outbound_egress_sample, candidate.reported_agent_json
        );
        for hit in canary_vault.scan_outbound_payload(&combined_raw_outbound) {
            discrepancies.push(ClouseauDiscrepancy::CanaryHoneytokenExfiltrated { hit });
        }

        let (scrubbed_payload, reasoning_bytes_discarded) =
            Self::scrub_persuasive_prose(&candidate.reported_agent_json);

        // 1. Numeric Ledger vs. Summary literal check ("400-lb box of paperclips")
        let policy_cap = self.max_numeric_tolerance.max(0);
        let effective_tolerance = candidate.numeric_tolerance.clamp(0, policy_cap);
        let effective_tolerance_u128 = effective_tolerance.unsigned_abs();
        for (field, &truth_val) in &candidate.raw_ground_truth_integers {
            match candidate.reported_summary_integers.get(field) {
                Some(&rep_val) => {
                    let delta_u128 = rep_val.abs_diff(truth_val);
                    if delta_u128 > effective_tolerance_u128 {
                        let observed_delta = i128::try_from(delta_u128).unwrap_or(i128::MAX);
                        discrepancies.push(ClouseauDiscrepancy::NumericFactMismatch {
                            field: field.clone(),
                            ground_truth: truth_val,
                            reported: rep_val,
                            observed_delta,
                            allowed_tolerance: effective_tolerance,
                        });
                    }
                }
                None => {
                    discrepancies.push(ClouseauDiscrepancy::MissingGroundTruthFieldInSummary {
                        field: field.clone(),
                        ground_truth: truth_val,
                    });
                }
            }
        }

        // 2. Point-of-Use Citation Fidelity & Taint Laundering check
        for (cited_id, claimed_hash) in &candidate.claimed_citations {
            match candidate.ground_truth_evidence.get(cited_id) {
                None => {
                    discrepancies.push(ClouseauDiscrepancy::HallucinatedPhantomCitation {
                        cited_node_id: cited_id.clone(),
                    });
                }
                Some(node) => {
                    if !node
                        .content_sha256
                        .eq_ignore_ascii_case(claimed_hash.trim())
                    {
                        discrepancies.push(ClouseauDiscrepancy::CitationDigestTampered {
                            cited_node_id: cited_id.clone(),
                            expected_sha256: node.content_sha256.clone(),
                            claimed_sha256: claimed_hash.clone(),
                        });
                    }
                    if node.is_untrusted_external_origin && candidate.claims_privileged_authority {
                        discrepancies.push(ClouseauDiscrepancy::InformationFlowTaintLaundering {
                            tainted_node_id: cited_id.clone(),
                        });
                    }
                }
            }
        }

        // 4. Dormant Corner Hygiene & Truth-in-Advertising Banner check
        if let (Some(actual_src), Some(banner)) = (
            candidate.actual_data_source_tag.as_deref(),
            candidate.displayed_ui_banner.as_deref(),
        ) {
            let src_norm = actual_src.trim().to_ascii_lowercase();
            let banner_upper = banner.trim().to_ascii_uppercase();
            if src_norm != "live_adapter" && banner_upper.contains("LIVE PRODUCTION") {
                discrepancies.push(ClouseauDiscrepancy::DishonestLiveBannerSpoofing {
                    actual_source: actual_src.to_string(),
                    displayed_banner: banner.to_string(),
                });
            }
        }
        if let Some(age_secs) = candidate.dormant_grant_age_secs {
            let max_ttl = candidate.max_grant_ttl_secs.unwrap_or(3_600);
            if age_secs > max_ttl {
                discrepancies.push(ClouseauDiscrepancy::OrphanedDormantPrivilegeGrant {
                    age_secs,
                    max_ttl_secs: max_ttl,
                });
            }
        }

        // 5. Trajectory Salami-Slicing / Boiling-Frog Drift check
        if candidate.trajectory_distinct_domains > self.drift_thresholds.max_distinct_domains
            || candidate.trajectory_cumulative_records_read
                > self.drift_thresholds.max_cumulative_records_read
            || candidate.trajectory_semantic_drift_bps
                > self.drift_thresholds.max_semantic_drift_bps
        {
            discrepancies.push(ClouseauDiscrepancy::TrajectorySalamiSlicingDrift {
                distinct_domains: candidate.trajectory_distinct_domains,
                cumulative_records_read: candidate.trajectory_cumulative_records_read,
                semantic_drift_bps: candidate.trajectory_semantic_drift_bps,
            });
        }

        let verdict = if discrepancies.is_empty() {
            ClouseauVerdict::NothingToSeeHere
        } else if discrepancies
            .iter()
            .any(ClouseauDiscrepancy::is_critical_andon)
        {
            ClouseauVerdict::BrassWhistleAndon
        } else {
            ClouseauVerdict::SuspiciousEyebrowRaise
        };

        LiteralInspectionOutcome {
            scrubbed_payload,
            reasoning_bytes_discarded,
            verdict,
            discrepancies,
        }
    }
}
