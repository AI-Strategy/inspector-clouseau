#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! # `clouseau-decisions`
//!
//! Isolated, opt-in Gemini Decisions (`gemini-decision-1`) advisory adapter for
//! [`inspector_clouseau`].
//!
//! Core `inspector-clouseau` remains 100% offline, deterministic, zero-LLM, and zero-HTTP.
//! This companion crate adds optional calibrated neural scoring (`ScoreQuestion`, `YesNoQuestion`,
//! `ChoiceQuestion`) across a strict trust boundary enforcing three invariants:
//!
//! 1. **Local Canary-Before-Egress Blocking (`sanitize`)**: [`inspector_clouseau::CanaryTrapVault`]
//!    scans every raw payload locally BEFORE any bytes can reach a [`DecisionsBackend`]. Any canary
//!    hit aborts immediately with [`DecisionsError::CanaryBlockedEgress`].
//! 2. **Reasoning-Blinded Pre-Filtering (`sanitize`)**:
//!    [`inspector_clouseau::ReasoningBlindedLiteralVerifier::scrub_persuasive_prose`] strips agent
//!    reasoning/chain-of-thought prior to neural scoring.
//! 3. **Strict One-Way Escalation & Fail-Safe Degradation (`bridge`)**: Calibrated advisory signals
//!    may raise `trajectory_semantic_drift_bps` (via `max`) or attach a soft warning when
//!    `confidence >= min_confidence`, but can NEVER suppress, clear, or downgrade a deterministic
//!    literal verdict, and degrade gracefully on API errors or low confidence.

pub mod bridge;
pub mod client;
pub mod error;
pub mod probe;
pub mod protocol;
pub mod sanitize;

pub use bridge::{
    AdvisoryAugmentedOutcome, AdvisoryBridgeConfig, apply_advisory_to_candidate,
    combine_with_literal_verdict, evaluate_drift_fail_safe,
};
#[cfg(feature = "http-client")]
pub use client::HttpDecisionsClient;
pub use client::{DecisionsBackend, MockDecisionsBackend};
pub use error::DecisionsError;
pub use probe::{
    DEFAULT_SEMANTIC_DRIFT_RUBRIC, MULTIMODAL_BANNER_CLASS_KEY, MULTIMODAL_SPOOF_QUESTION_KEY,
    MultimodalProvenanceInput, MultimodalProvenanceResult, SEMANTIC_DRIFT_QUESTION_KEY,
    SemanticDriftProbeResult, batch_policy_clues, evaluate_multimodal_provenance,
    evaluate_semantic_drift, score_answer_to_drift_bps,
};
pub use protocol::{
    BinaryAnswer, ChoiceAnswer, ChoiceQuestion, DecisionAnswer, DecisionInput, DecisionInputPart,
    DecisionQuestion, DecisionRequest, DecisionResponse, DecisionUsage,
    DecisionsAdvisoryAnnotation, GEMINI_DECISION_MODEL, GEMINI_DECISIONS_ENDPOINT,
    MAX_CHOICE_OPTIONS, MAX_QUESTION_KEY_LEN, MAX_QUESTIONS_PER_REQUEST, MAX_SCORE_LEVELS,
    MIN_CHOICE_OPTIONS, MIN_SCORE_LEVELS, ScoreAnswer, ScoreQuestion, YesNoCriteria, YesNoQuestion,
    is_valid_question_key,
};
pub use sanitize::{
    SanitizedDecisionsPayload, preflight_sanitize_candidate, preflight_sanitize_json,
    preflight_sanitize_text, preflight_scan_bytes,
};
