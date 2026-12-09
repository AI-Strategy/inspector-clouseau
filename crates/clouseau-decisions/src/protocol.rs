//! Typed protocol definitions for Google's Gemini Decisions API (`gemini-decision-1`).
//!
//! Matches the official `v1beta/decisions` schema:
//! - Model: `"gemini-decision-1"`
//! - Shared multimodal `input` (text, inline base64 images/PDFs)
//! - Up to `1_000` independent questions per request (`YesNoQuestion` / `"noul"`,
//!   `ChoiceQuestion` / `"choice"`, `ScoreQuestion` / `"score"`)
//! - Zero-output-token calibrated probability, choice, expected score, and confidence responses.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::DecisionsError;

/// Official Gemini Decisions model identifier.
pub const GEMINI_DECISION_MODEL: &str = "gemini-decision-1";

/// Official Gemini Developer API `v1beta` Decisions REST endpoint.
pub const GEMINI_DECISIONS_ENDPOINT: &str =
    "https://generativelanguage.googleapis.com/v1beta/decisions";

/// Maximum number of independent questions allowed in a single Decisions API request.
pub const MAX_QUESTIONS_PER_REQUEST: usize = 1_000;

/// Minimum options required for a [`ChoiceQuestion`].
pub const MIN_CHOICE_OPTIONS: usize = 2;

/// Maximum options allowed for a [`ChoiceQuestion`].
pub const MAX_CHOICE_OPTIONS: usize = 255;

/// Minimum ordered rubric levels required for a [`ScoreQuestion`].
pub const MIN_SCORE_LEVELS: usize = 2;

/// Maximum ordered rubric levels allowed for a [`ScoreQuestion`].
pub const MAX_SCORE_LEVELS: usize = 255;

/// Maximum byte length of a question dictionary key (`[A-Za-z0-9_-]{1,64}`).
pub const MAX_QUESTION_KEY_LEN: usize = 64;

/// Shared context input passed to `gemini-decision-1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DecisionInput {
    /// Plain UTF-8 text input.
    Text(String),
    /// Multimodal array of text and inline base64 media blocks.
    Parts(Vec<DecisionInputPart>),
}

/// Individual multimodal input part inside [`DecisionInput::Parts`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DecisionInputPart {
    /// Text context block.
    Text { text: String },
    /// Inline base64-encoded image block (e.g. `image/png`, `image/jpeg`).
    Image { mime_type: String, data: String },
    /// Inline base64-encoded document block (e.g. `application/pdf`).
    Document { mime_type: String, data: String },
    /// Generic inline base64 data block.
    InlineData { mime_type: String, data: String },
}

/// Optional semantic condition definitions for a [`YesNoQuestion`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YesNoCriteria {
    #[serde(rename = "true")]
    pub true_condition: String,
    #[serde(rename = "false")]
    pub false_condition: String,
}

/// Binary yes/no proposition (`type = "noul"` in the Decisions API schema).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YesNoQuestion {
    pub instructions: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub criteria: Option<YesNoCriteria>,
}

/// Single-select multiple-choice question (`type = "choice"`, 2..=255 options).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChoiceQuestion {
    pub instructions: String,
    pub criteria: BTreeMap<String, String>,
}

/// Ordered rubric rating question (`type = "score"`, 2..=255 ordered levels).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoreQuestion {
    pub instructions: String,
    pub criteria: Vec<String>,
}

/// Tagged union of the three official `gemini-decision-1` question types.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DecisionQuestion {
    /// Binary proposition (`"noul"`).
    #[serde(rename = "noul")]
    YesNo(YesNoQuestion),
    /// Multiple choice (`"choice"`).
    Choice(ChoiceQuestion),
    /// Ordered rubric score (`"score"`).
    Score(ScoreQuestion),
}

/// Request payload sent to `POST /v1beta/decisions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionRequest {
    pub model: String,
    pub input: DecisionInput,
    pub questions: BTreeMap<String, DecisionQuestion>,
}

impl DecisionRequest {
    /// Constructs a new request targeting [`GEMINI_DECISION_MODEL`].
    #[must_use]
    pub fn new(input: DecisionInput, questions: BTreeMap<String, DecisionQuestion>) -> Self {
        Self {
            model: GEMINI_DECISION_MODEL.to_string(),
            input,
            questions,
        }
    }

    /// Validates batch size (`1..=1_000`), question key format (`[A-Za-z0-9_-]{1,64}`),
    /// non-empty instructions, and option/level bounds (`2..=255`).
    pub fn validate(&self) -> Result<(), DecisionsError> {
        if self.model.trim().is_empty() {
            return Err(DecisionsError::InvalidConfiguration(
                "DecisionRequest.model must be non-empty".to_string(),
            ));
        }
        if self.questions.is_empty() {
            return Err(DecisionsError::EmptyQuestionBatch);
        }
        if self.questions.len() > MAX_QUESTIONS_PER_REQUEST {
            return Err(DecisionsError::BatchLimitExceeded {
                count: self.questions.len(),
                max: MAX_QUESTIONS_PER_REQUEST,
            });
        }

        for (key, question) in &self.questions {
            if !is_valid_question_key(key) {
                return Err(DecisionsError::InvalidQuestionKey { key: key.clone() });
            }
            match question {
                DecisionQuestion::YesNo(q) => {
                    if q.instructions.trim().is_empty() {
                        return Err(DecisionsError::InvalidQuestionCriteria {
                            key: key.clone(),
                            reason: "instructions must be non-empty".to_string(),
                        });
                    }
                }
                DecisionQuestion::Choice(q) => {
                    if q.instructions.trim().is_empty() {
                        return Err(DecisionsError::InvalidQuestionCriteria {
                            key: key.clone(),
                            reason: "instructions must be non-empty".to_string(),
                        });
                    }
                    let len = q.criteria.len();
                    if !(MIN_CHOICE_OPTIONS..=MAX_CHOICE_OPTIONS).contains(&len) {
                        return Err(DecisionsError::InvalidQuestionCriteria {
                            key: key.clone(),
                            reason: format!(
                                "choice criteria must have {MIN_CHOICE_OPTIONS}..={MAX_CHOICE_OPTIONS} options, got {len}"
                            ),
                        });
                    }
                }
                DecisionQuestion::Score(q) => {
                    if q.instructions.trim().is_empty() {
                        return Err(DecisionsError::InvalidQuestionCriteria {
                            key: key.clone(),
                            reason: "instructions must be non-empty".to_string(),
                        });
                    }
                    let len = q.criteria.len();
                    if !(MIN_SCORE_LEVELS..=MAX_SCORE_LEVELS).contains(&len) {
                        return Err(DecisionsError::InvalidQuestionCriteria {
                            key: key.clone(),
                            reason: format!(
                                "score criteria must have {MIN_SCORE_LEVELS}..={MAX_SCORE_LEVELS} ordered levels, got {len}"
                            ),
                        });
                    }
                }
            }
        }

        Ok(())
    }
}

/// Validates that a question dictionary key matches `[A-Za-z0-9_-]{1,64}`.
#[must_use]
pub fn is_valid_question_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_QUESTION_KEY_LEN
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Calibrated binary answer (`type = "noul"`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BinaryAnswer {
    /// Calibrated probability (`0.01..=0.99`, bounded within `0.0..=1.0`) that the statement holds true.
    pub noul: f64,
    /// Model calibration confidence in `0.0..=1.0`.
    pub confidence: f64,
}

impl BinaryAnswer {
    /// Returns the calibrated probability that the binary proposition is true.
    #[must_use]
    pub const fn probability(&self) -> f64 {
        self.noul
    }

    /// Validates that `noul` and `confidence` are finite probabilities in `0.0..=1.0`.
    pub fn validate(&self) -> Result<(), DecisionsError> {
        validate_unit_interval("noul", self.noul)?;
        validate_unit_interval("confidence", self.confidence)?;
        Ok(())
    }
}

/// Calibrated single-select choice answer (`type = "choice"`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChoiceAnswer {
    /// Winning option key selected by the model.
    pub choice: String,
    /// Per-option calibrated probability distribution (sums to ~1.0).
    #[serde(default)]
    pub probabilities: BTreeMap<String, f64>,
    /// Model calibration confidence in `0.0..=1.0`.
    pub confidence: f64,
}

impl ChoiceAnswer {
    /// Validates that `confidence` and all option probabilities are finite values in `0.0..=1.0`.
    pub fn validate(&self) -> Result<(), DecisionsError> {
        validate_unit_interval("confidence", self.confidence)?;
        for &p in self.probabilities.values() {
            validate_unit_interval("probabilities", p)?;
        }
        Ok(())
    }
}

/// Calibrated ordered rubric score answer (`type = "score"`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScoreAnswer {
    /// Probability-weighted expected score across `0.0..=(legend.len() - 1)`.
    pub score: f64,
    /// Ordered rubric level labels echoed from the request.
    #[serde(default)]
    pub legend: Vec<String>,
    /// Per-level calibrated probability distribution.
    #[serde(default)]
    pub probabilities: BTreeMap<String, f64>,
    /// Model calibration confidence in `0.0..=1.0`.
    pub confidence: f64,
}

impl ScoreAnswer {
    /// Validates that `score` is finite and non-negative, and `confidence`/probabilities are in `0.0..=1.0`.
    pub fn validate(&self) -> Result<(), DecisionsError> {
        if !self.score.is_finite() || self.score < 0.0 {
            return Err(DecisionsError::InvalidProbability {
                field: "score",
                value: self.score,
            });
        }
        validate_unit_interval("confidence", self.confidence)?;
        for &p in self.probabilities.values() {
            validate_unit_interval("probabilities", p)?;
        }
        Ok(())
    }
}

/// Tagged union of the three official `gemini-decision-1` answer types.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DecisionAnswer {
    /// Binary probability answer (`"noul"`).
    #[serde(rename = "noul")]
    Binary(BinaryAnswer),
    /// Single-select choice answer (`"choice"`).
    Choice(ChoiceAnswer),
    /// Rubric score answer (`"score"`).
    Score(ScoreAnswer),
}

impl DecisionAnswer {
    /// Returns the wire type name (`"noul"`, `"choice"`, or `"score"`).
    #[must_use]
    pub const fn type_name(&self) -> &'static str {
        match self {
            Self::Binary(_) => "noul",
            Self::Choice(_) => "choice",
            Self::Score(_) => "score",
        }
    }
}

/// Token accounting returned by the Decisions API (`candidates_token_count` is always `0`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DecisionUsage {
    #[serde(default)]
    pub prompt_tokens_by_modality: BTreeMap<String, u64>,
    #[serde(default)]
    pub candidates_token_count: u64,
    #[serde(default)]
    pub total_token_count: u64,
}

/// Response payload returned by `POST /v1beta/decisions`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionResponse {
    pub answers: BTreeMap<String, DecisionAnswer>,
    #[serde(default)]
    pub usage: Option<DecisionUsage>,
}

/// Advisory annotation produced by `clouseau-decisions` for downstream bridge consumption.
///
/// Strictly advisory: may only raise `trajectory_semantic_drift_bps` or attach a soft warning when
/// `confidence >= min_confidence`, and can NEVER suppress or downgrade a literal Clouseau verdict.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionsAdvisoryAnnotation {
    pub model: String,
    pub probe_name: String,
    #[serde(default = "default_advisory_only")]
    pub advisory_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_drift_bps: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calibrated_probability: Option<f64>,
    pub confidence: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory_warning: Option<String>,
    pub reasoning_bytes_discarded: usize,
    pub applied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub degraded_reason: Option<String>,
}

const fn default_advisory_only() -> bool {
    true
}

fn validate_unit_interval(field: &'static str, value: f64) -> Result<(), DecisionsError> {
    if !value.is_finite() || !(0.0..=1.0).contains(&value) {
        return Err(DecisionsError::InvalidProbability { field, value });
    }
    Ok(())
}
