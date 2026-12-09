//! Strict One-Way Escalation Bridge (`bridge`).
//!
//! Connects calibrated advisory signals from `gemini-decision-1` to deterministic
//! `inspector-clouseau` candidates and literal verdicts while mathematically enforcing:
//!
//! 1. **Monotonicity (One-Way Escalation)**:
//!    - [`apply_advisory_to_candidate`] may only *raise* `candidate.trajectory_semantic_drift_bps`
//!      via `max` (capped at `10_000`) when `annotation.confidence >= config.min_confidence`.
//!      It can NEVER lower `trajectory_semantic_drift_bps`.
//!    - [`combine_with_literal_verdict`] guarantees `effective_verdict >= literal_outcome.verdict`
//!      for all inputs. An advisory signal can NEVER suppress, clear, or downgrade a
//!      `SuspiciousEyebrowRaise` or `BrassWhistleAndon`, nor alter `literal_outcome.discrepancies`.
//!    - Soft advisory warnings may escalate `NothingToSeeHere` at most to `SuspiciousEyebrowRaise`;
//!      they never unilaterally fabricate a literal `BrassWhistleAndon` without a deterministic
//!      critical discrepancy.
//! 2. **Fail-Safe Degradation**:
//!    - On low confidence (`confidence < min_confidence`) or non-canary backend errors (network
//!      outage, timeout, invalid response), [`evaluate_drift_fail_safe`] degrades gracefully,
//!      leaving the candidate untouched so core deterministic inspection continues unimpeded.
//!    - [`DecisionsError::CanaryBlockedEgress`] is NEVER swallowed and always propagates.

use inspector_clouseau::{
    CanaryTrapVault, ClouseauSpotCheckCandidate, ClouseauVerdict, LiteralInspectionOutcome,
};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::{
    client::DecisionsBackend,
    error::DecisionsError,
    probe::evaluate_semantic_drift,
    protocol::{DecisionsAdvisoryAnnotation, GEMINI_DECISION_MODEL},
};

/// Configuration controlling when calibrated `clouseau-decisions` advisory signals are applied.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct AdvisoryBridgeConfig {
    /// Minimum calibration confidence (`0.0..=1.0`) required before an advisory signal may raise
    /// `trajectory_semantic_drift_bps` or attach a soft warning. Defaults to `0.75`.
    pub min_confidence: f64,
    /// Minimum calibrated probability (`0.0..=1.0`) for binary advisory warnings to escalate
    /// `NothingToSeeHere` -> `SuspiciousEyebrowRaise`. Defaults to `0.70`.
    pub min_warning_probability: f64,
}

impl Default for AdvisoryBridgeConfig {
    fn default() -> Self {
        Self {
            min_confidence: 0.75,
            min_warning_probability: 0.70,
        }
    }
}

impl AdvisoryBridgeConfig {
    /// Validates that thresholds are finite values within `0.0..=1.0`.
    pub fn validate(&self) -> Result<(), DecisionsError> {
        if !self.min_confidence.is_finite() || !(0.0..=1.0).contains(&self.min_confidence) {
            return Err(DecisionsError::InvalidProbability {
                field: "min_confidence",
                value: self.min_confidence,
            });
        }
        if !self.min_warning_probability.is_finite()
            || !(0.0..=1.0).contains(&self.min_warning_probability)
        {
            return Err(DecisionsError::InvalidProbability {
                field: "min_warning_probability",
                value: self.min_warning_probability,
            });
        }
        Ok(())
    }
}

/// Combined result pairing Clouseau's untouched deterministic [`LiteralInspectionOutcome`] with
/// strictly monotonic advisory warnings and annotations.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdvisoryAugmentedOutcome {
    /// Original deterministic outcome from `ReasoningBlindedLiteralVerifier` (never altered).
    pub literal_outcome: LiteralInspectionOutcome,
    /// Effective verdict after one-way advisory escalation.
    ///
    /// Invariant: `effective_verdict >= literal_outcome.verdict` ALWAYS holds.
    pub effective_verdict: ClouseauVerdict,
    /// Soft advisory warnings attached when `confidence >= min_confidence`.
    pub advisory_warnings: Vec<String>,
    /// Raw advisory annotations recorded for auditability.
    pub annotations: Vec<DecisionsAdvisoryAnnotation>,
}

/// Strictly one-way candidate augmentation: raises `candidate.trajectory_semantic_drift_bps` via
/// `max` when `annotation.confidence >= config.min_confidence` and `suggested_drift_bps` is set.
///
/// Returns `true` if `candidate.trajectory_semantic_drift_bps` was raised, or `false` if the
/// annotation was below confidence, degraded, or did not exceed the existing drift score.
/// NEVER decreases `candidate.trajectory_semantic_drift_bps`.
pub fn apply_advisory_to_candidate(
    candidate: &mut ClouseauSpotCheckCandidate,
    annotation: &DecisionsAdvisoryAnnotation,
    config: &AdvisoryBridgeConfig,
) -> bool {
    if annotation.degraded_reason.is_some()
        || !annotation.confidence.is_finite()
        || !config.min_confidence.is_finite()
        || annotation.confidence < config.min_confidence
    {
        return false;
    }

    let Some(suggested_bps) = annotation.suggested_drift_bps else {
        return false;
    };

    let bounded = suggested_bps.min(10_000);
    if bounded > candidate.trajectory_semantic_drift_bps {
        candidate.trajectory_semantic_drift_bps = bounded;
        true
    } else {
        false
    }
}

/// Combines deterministic [`LiteralInspectionOutcome`] with one or more
/// [`DecisionsAdvisoryAnnotation`]s under strict one-way escalation.
///
/// Guarantees:
/// - `effective_verdict >= literal_outcome.verdict` ALWAYS.
/// - `literal_outcome.discrepancies` and `literal_outcome.verdict` are NEVER suppressed, cleared,
///   or downgraded.
/// - Low-confidence or degraded annotations are ignored cleanly (fail-safe).
/// - Qualified advisory warnings attach to `advisory_warnings` and escalate `NothingToSeeHere` at
///   most to `SuspiciousEyebrowRaise` (never fabricating a literal `BrassWhistleAndon`).
#[must_use]
pub fn combine_with_literal_verdict(
    literal_outcome: LiteralInspectionOutcome,
    mut annotations: Vec<DecisionsAdvisoryAnnotation>,
    config: &AdvisoryBridgeConfig,
) -> AdvisoryAugmentedOutcome {
    let mut effective_verdict = literal_outcome.verdict;
    let mut advisory_warnings = Vec::new();

    for annotation in &mut annotations {
        if annotation.degraded_reason.is_some()
            || !annotation.confidence.is_finite()
            || !config.min_confidence.is_finite()
            || annotation.confidence < config.min_confidence
        {
            continue;
        }

        if let Some(prob) = annotation.calibrated_probability
            && (!prob.is_finite() || prob < config.min_warning_probability)
        {
            continue;
        }

        if let Some(ref warning) = annotation.advisory_warning {
            annotation.applied = true;
            advisory_warnings.push(warning.clone());
            // Strict one-way escalation: max with SuspiciousEyebrowRaise.
            // Never downgrades SuspiciousEyebrowRaise or BrassWhistleAndon.
            effective_verdict = effective_verdict.max(ClouseauVerdict::SuspiciousEyebrowRaise);
        }
    }

    debug_assert!(effective_verdict >= literal_outcome.verdict);

    AdvisoryAugmentedOutcome {
        literal_outcome,
        effective_verdict,
        advisory_warnings,
        annotations,
    }
}

/// Runs [`evaluate_semantic_drift`] and applies the result to `candidate` with fail-safe
/// degradation on non-canary backend errors.
///
/// - If a local canary leak is detected (`DecisionsError::CanaryBlockedEgress`), the error is
///   **immediately propagated** (never swallowed).
/// - If the backend returns a transport, timeout, or serialization error, this function logs a
///   warning, leaves `candidate` untouched, and returns a degraded [`DecisionsAdvisoryAnnotation`]
///   with `applied = false`.
pub fn evaluate_drift_fail_safe(
    backend: &dyn DecisionsBackend,
    vault: &CanaryTrapVault,
    charter: &str,
    candidate: &mut ClouseauSpotCheckCandidate,
    config: &AdvisoryBridgeConfig,
) -> Result<DecisionsAdvisoryAnnotation, DecisionsError> {
    config.validate()?;

    match evaluate_semantic_drift(backend, vault, charter, candidate) {
        Ok(mut result) => {
            let raised = apply_advisory_to_candidate(candidate, &result.annotation, config);
            result.annotation.applied = raised;
            if !raised && result.confidence < config.min_confidence {
                result.annotation.degraded_reason = Some(format!(
                    "confidence {:.2} below min_confidence {:.2}",
                    result.confidence, config.min_confidence
                ));
            }
            Ok(result.annotation)
        }
        Err(err @ DecisionsError::CanaryBlockedEgress { .. }) => Err(err),
        Err(err) => {
            warn!(
                event = "clouseau_decisions_fail_safe_degraded",
                probe = "semantic_drift",
                error = %err,
                "clouseau-decisions degraded fail-safe; proceeding with deterministic literal checks only"
            );
            Ok(DecisionsAdvisoryAnnotation {
                model: GEMINI_DECISION_MODEL.to_string(),
                probe_name: "semantic_drift".to_string(),
                advisory_only: true,
                suggested_drift_bps: None,
                calibrated_probability: None,
                confidence: 0.0,
                advisory_warning: None,
                reasoning_bytes_discarded: 0,
                applied: false,
                degraded_reason: Some(err.to_string()),
            })
        }
    }
}
