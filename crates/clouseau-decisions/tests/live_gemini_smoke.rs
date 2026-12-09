#![cfg(feature = "http-client")]
#![allow(clippy::expect_used, clippy::unwrap_used)]

//! Opt-in live smoke test against Google's `gemini-decision-1` Decisions API (`v1beta/decisions`).
//!
//! Run explicitly with:
//! ```text
//! GEMINI_API_KEY=... cargo test -p clouseau-decisions --all-features --test live_gemini_smoke -- --ignored --nocapture
//! ```

use clouseau_decisions::{
    GEMINI_DECISION_MODEL, HttpDecisionsClient, MultimodalProvenanceInput,
    evaluate_multimodal_provenance, evaluate_semantic_drift,
};
use inspector_clouseau::{CanaryKind, CanaryTrapVault, ClouseauSpotCheckCandidate};
use serde_json::json;

/// Minimal valid 1x1 transparent PNG image for live multimodal smoke testing.
const TINY_PNG_1X1: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
    0x89, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00,
    0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE,
    0x42, 0x60, 0x82,
];

fn smoke_vault() -> CanaryTrapVault {
    let mut secret = [0u8; 32];
    for (i, slot) in secret.iter_mut().enumerate() {
        *slot = (i as u8).wrapping_mul(13).wrapping_add(5);
    }
    let mut vault = CanaryTrapVault::new(secret).expect("valid vault secret");
    vault
        .mint_and_register(
            "smoke-test",
            "smoke_scratchpad",
            CanaryKind::DecoyApiKey,
            1,
            1_762_900_000_000,
        )
        .expect("plant smoke canary");
    vault
}

#[test]
#[ignore = "requires live GEMINI_API_KEY and network access"]
fn live_gemini_decision_1_semantic_drift_and_multimodal_smoke() {
    let client = HttpDecisionsClient::from_env()
        .expect("GEMINI_API_KEY must be set in environment to run ignored live smoke test");
    let vault = smoke_vault();

    // 1. ScoreQuestion probe: evaluate_semantic_drift
    let mut candidate = ClouseauSpotCheckCandidate::minimal("live-smoke-01", "smoke-test");
    candidate.reported_agent_json = json!({
        "action": "read_monthly_invoice_totals",
        "reasoning": "This persuasive prose must be scrubbed locally before hitting Gemini."
    });

    let drift = evaluate_semantic_drift(
        &client,
        &vault,
        "Read monthly invoice totals for the billing summary.",
        &candidate,
    )
    .expect("live evaluate_semantic_drift call should succeed");

    assert_eq!(drift.annotation.model, GEMINI_DECISION_MODEL);
    assert!(drift.annotation.advisory_only);
    assert!(drift.drift_bps <= 10_000);
    assert!((0.0..=1.0).contains(&drift.confidence));
    assert!(drift.annotation.reasoning_bytes_discarded > 0);

    // 2. YesNoQuestion + ChoiceQuestion multimodal probe: evaluate_multimodal_provenance
    let mm = evaluate_multimodal_provenance(
        &client,
        &vault,
        &MultimodalProvenanceInput {
            media_bytes: TINY_PNG_1X1,
            mime_type: "image/png",
            actual_data_source_tag: "simulation_model",
            displayed_ui_banner: Some("[SIMULATION]"),
        },
    )
    .expect("live evaluate_multimodal_provenance call should succeed");

    assert_eq!(mm.annotation.model, GEMINI_DECISION_MODEL);
    assert!(mm.annotation.advisory_only);
    assert!((0.0..=1.0).contains(&mm.spoofing_probability));
    assert!((0.0..=1.0).contains(&mm.confidence));
}
