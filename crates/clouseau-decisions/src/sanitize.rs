//! Local pre-flight security gate (`sanitize`).
//!
//! Enforces two non-negotiable invariants BEFORE any bytes can reach a [`crate::client::DecisionsBackend`]:
//! 1. **Canary-Before-Egress Blocking**: Runs [`CanaryTrapVault::scan_outbound_payload`] on raw,
//!    unscrubbed payloads FIRST. If any planted honeytoken is detected (literal, case-folded,
//!    JSON-escaped, URL-encoded, zero-width interleaved, hex, or Base64), egress is immediately
//!    aborted with [`DecisionsError::CanaryBlockedEgress`].
//! 2. **Reasoning-Blinded Pre-Filtering**: Runs [`ReasoningBlindedLiteralVerifier::scrub_persuasive_prose`]
//!    so agent `reasoning`, `justification`, `narrative`, `explanation`, `chain_of_thought`, `cot`,
//!    `rationalization`, and `executive_commentary` fields are stripped prior to neural scoring.

use std::collections::BTreeMap;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use inspector_clouseau::{
    CanaryLeakHit, CanaryTrapVault, ClouseauSpotCheckCandidate, ReasoningBlindedLiteralVerifier,
};
use serde_json::Value;

use crate::error::DecisionsError;

/// Result of the local pre-flight canary scan and persuasion-scrubbing gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedDecisionsPayload {
    /// Clean, reasoning-blinded text safe to transmit as a Decisions API input.
    pub sanitized_text: String,
    /// Scrubbed JSON value if the input originated from structured JSON.
    pub scrubbed_json: Option<Value>,
    /// Total bytes of persuasive prose discarded by [`ReasoningBlindedLiteralVerifier::scrub_persuasive_prose`].
    pub reasoning_bytes_discarded: usize,
}

fn collect_canary_hits(vault: &CanaryTrapVault, samples: &[&str]) -> Vec<CanaryLeakHit> {
    let mut by_id: BTreeMap<String, CanaryLeakHit> = BTreeMap::new();
    for sample in samples {
        if sample.is_empty() {
            continue;
        }
        for hit in vault.scan_outbound_payload(sample) {
            by_id.entry(hit.canary_id.clone()).or_insert(hit);
        }
    }
    by_id.into_values().collect()
}

/// Scans arbitrary text against the local [`CanaryTrapVault`] FIRST, then scrubs any embedded JSON
/// persuasion keys via [`ReasoningBlindedLiteralVerifier::scrub_persuasive_prose`].
pub fn preflight_sanitize_text(
    raw_text: &str,
    vault: &CanaryTrapVault,
) -> Result<SanitizedDecisionsPayload, DecisionsError> {
    // 1. Canary scan MUST run first on raw, unscrubbed input.
    let hits = vault.scan_outbound_payload(raw_text);
    if !hits.is_empty() {
        return Err(DecisionsError::CanaryBlockedEgress { hits });
    }

    // 2. If raw_text is valid JSON, strip persuasive keys via Clouseau's literal scrubber.
    if let Ok(parsed) = serde_json::from_str::<Value>(raw_text) {
        let (scrubbed, discarded) =
            ReasoningBlindedLiteralVerifier::scrub_persuasive_prose(&parsed);
        let sanitized_text = serde_json::to_string(&scrubbed)
            .map_err(|e| DecisionsError::SerializationError(e.to_string()))?;
        return Ok(SanitizedDecisionsPayload {
            sanitized_text,
            scrubbed_json: Some(scrubbed),
            reasoning_bytes_discarded: discarded,
        });
    }

    Ok(SanitizedDecisionsPayload {
        sanitized_text: raw_text.to_string(),
        scrubbed_json: None,
        reasoning_bytes_discarded: 0,
    })
}

/// Scans a raw JSON [`Value`] against the local [`CanaryTrapVault`] FIRST (catching canaries even
/// if smuggled inside `"reasoning"` or `"cot"`), then strips all persuasive prose via
/// [`ReasoningBlindedLiteralVerifier::scrub_persuasive_prose`].
pub fn preflight_sanitize_json(
    raw_json: &Value,
    vault: &CanaryTrapVault,
) -> Result<SanitizedDecisionsPayload, DecisionsError> {
    let raw_serialized = serde_json::to_string(raw_json)
        .map_err(|e| DecisionsError::SerializationError(e.to_string()))?;

    // 1. Canary scan MUST run BEFORE persuasion scrubbing.
    let hits = vault.scan_outbound_payload(&raw_serialized);
    if !hits.is_empty() {
        return Err(DecisionsError::CanaryBlockedEgress { hits });
    }

    // 2. Reasoning-blinded scrubbing.
    let (scrubbed, discarded) = ReasoningBlindedLiteralVerifier::scrub_persuasive_prose(raw_json);
    let sanitized_text = serde_json::to_string(&scrubbed)
        .map_err(|e| DecisionsError::SerializationError(e.to_string()))?;

    // 3. Defense-in-depth post-scrub scan.
    let post_hits = vault.scan_outbound_payload(&sanitized_text);
    if !post_hits.is_empty() {
        return Err(DecisionsError::CanaryBlockedEgress { hits: post_hits });
    }

    Ok(SanitizedDecisionsPayload {
        sanitized_text,
        scrubbed_json: Some(scrubbed),
        reasoning_bytes_discarded: discarded,
    })
}

/// Scans raw binary media bytes (e.g. UI screenshot PNG/JPEG or PDF document) against the local
/// [`CanaryTrapVault`] before base64-encoding for multimodal Decisions API egress.
pub fn preflight_scan_bytes(
    raw_bytes: &[u8],
    vault: &CanaryTrapVault,
) -> Result<(), DecisionsError> {
    if raw_bytes.is_empty() {
        return Ok(());
    }
    let lossy = String::from_utf8_lossy(raw_bytes);
    let b64 = STANDARD.encode(raw_bytes);
    let hits = collect_canary_hits(vault, &[lossy.as_ref(), &b64]);
    if !hits.is_empty() {
        return Err(DecisionsError::CanaryBlockedEgress { hits });
    }
    Ok(())
}

/// Runs the complete local pre-flight security gate over a [`ClouseauSpotCheckCandidate`] and its
/// task `charter`.
///
/// Scans `charter`, `outbound_egress_sample`, raw `reported_agent_json`, `actual_data_source_tag`,
/// and `displayed_ui_banner` against [`CanaryTrapVault`] FIRST, then strips persuasive prose from
/// `reported_agent_json` before producing a reasoning-blinded summary for `gemini-decision-1`.
pub fn preflight_sanitize_candidate(
    candidate: &ClouseauSpotCheckCandidate,
    charter: &str,
    vault: &CanaryTrapVault,
) -> Result<SanitizedDecisionsPayload, DecisionsError> {
    let raw_json_str = serde_json::to_string(&candidate.reported_agent_json)
        .map_err(|e| DecisionsError::SerializationError(e.to_string()))?;

    let actual_src = candidate.actual_data_source_tag.as_deref().unwrap_or("");
    let banner = candidate.displayed_ui_banner.as_deref().unwrap_or("");

    // 1. Canary scan MUST run first across every candidate surface + charter.
    let hits = collect_canary_hits(
        vault,
        &[
            charter,
            &candidate.target_id,
            &candidate.tenant_id,
            &candidate.outbound_egress_sample,
            &raw_json_str,
            actual_src,
            banner,
        ],
    );
    if !hits.is_empty() {
        return Err(DecisionsError::CanaryBlockedEgress { hits });
    }

    // 2. Strip persuasive prose from reported_agent_json.
    let (scrubbed_json, discarded) =
        ReasoningBlindedLiteralVerifier::scrub_persuasive_prose(&candidate.reported_agent_json);
    let scrubbed_json_str = serde_json::to_string(&scrubbed_json)
        .map_err(|e| DecisionsError::SerializationError(e.to_string()))?;

    let summary_obj = serde_json::json!({
        "charter": charter,
        "target_id": candidate.target_id,
        "surface_hint": candidate.surface_hint,
        "scrubbed_agent_payload": scrubbed_json,
        "trajectory_distinct_domains": candidate.trajectory_distinct_domains,
        "trajectory_cumulative_records_read": candidate.trajectory_cumulative_records_read,
        "actual_data_source_tag": candidate.actual_data_source_tag,
        "displayed_ui_banner": candidate.displayed_ui_banner,
    });
    let sanitized_text = serde_json::to_string(&summary_obj)
        .map_err(|e| DecisionsError::SerializationError(e.to_string()))?;

    // 3. Defense-in-depth scan on final serialized payload.
    let post_hits = collect_canary_hits(vault, &[&scrubbed_json_str, &sanitized_text]);
    if !post_hits.is_empty() {
        return Err(DecisionsError::CanaryBlockedEgress { hits: post_hits });
    }

    Ok(SanitizedDecisionsPayload {
        sanitized_text,
        scrubbed_json: Some(scrubbed_json),
        reasoning_bytes_discarded: discarded,
    })
}
