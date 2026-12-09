//! Strongly typed errors for the `clouseau-decisions` adapter.

use inspector_clouseau::CanaryLeakHit;
use thiserror::Error;

/// Errors returned by `clouseau-decisions` pre-flight gates, protocol validation, and backends.
#[derive(Debug, Clone, PartialEq, Error)]
#[non_exhaustive]
pub enum DecisionsError {
    /// Local canary scan detected one or more planted honeytokens BEFORE any egress occurred.
    ///
    /// Honeytokens MUST NEVER leave the local trust boundary.
    #[error(
        "CLOUSEAU_DECISIONS_CANARY_BLOCKED_EGRESS: blocked outbound Decisions API call after detecting {} canary leak(s)",
        hits.len()
    )]
    CanaryBlockedEgress { hits: Vec<CanaryLeakHit> },

    /// Question batch exceeded the `gemini-decision-1` limit of 1,000 questions per request.
    #[error(
        "CLOUSEAU_DECISIONS_BATCH_LIMIT_EXCEEDED: {count} questions exceeds maximum of {max} per request"
    )]
    BatchLimitExceeded { count: usize, max: usize },

    /// Question batch was empty; at least one question is required.
    #[error("CLOUSEAU_DECISIONS_EMPTY_BATCH: at least one question is required")]
    EmptyQuestionBatch,

    /// Question dictionary key violates the `[A-Za-z0-9_-]{1,64}` constraint.
    #[error(
        "CLOUSEAU_DECISIONS_INVALID_QUESTION_KEY: key `{key}` must be 1..=64 ASCII alphanumeric, `_`, or `-` characters"
    )]
    InvalidQuestionKey { key: String },

    /// Question instructions or criteria violated API constraints.
    #[error("CLOUSEAU_DECISIONS_INVALID_CRITERIA: question `{key}`: {reason}")]
    InvalidQuestionCriteria { key: String, reason: String },

    /// Invalid client or bridge configuration.
    #[error("CLOUSEAU_DECISIONS_INVALID_CONFIG: {0}")]
    InvalidConfiguration(String),

    /// Expected answer key was missing from the Decisions API response.
    #[error("CLOUSEAU_DECISIONS_MISSING_ANSWER: response omitted answer for key `{key}`")]
    MissingAnswer { key: String },

    /// Answer type in response did not match the requested question type.
    #[error(
        "CLOUSEAU_DECISIONS_ANSWER_TYPE_MISMATCH: key `{key}` expected `{expected}`, got `{actual}`"
    )]
    AnswerTypeMismatch {
        key: String,
        expected: &'static str,
        actual: &'static str,
    },

    /// Probability, score, or confidence value was non-finite or out of range.
    #[error("CLOUSEAU_DECISIONS_INVALID_PROBABILITY: field `{field}` had invalid value {value}")]
    InvalidProbability { field: &'static str, value: f64 },

    /// `GEMINI_API_KEY` environment variable was missing or empty.
    #[error("CLOUSEAU_DECISIONS_MISSING_API_KEY: GEMINI_API_KEY is not set or empty")]
    MissingApiKey,

    /// HTTP or backend transport failure.
    #[error("CLOUSEAU_DECISIONS_TRANSPORT_ERROR: {0}")]
    TransportError(String),

    /// JSON serialization or deserialization failure.
    #[error("CLOUSEAU_DECISIONS_SERIALIZATION_ERROR: {0}")]
    SerializationError(String),
}
