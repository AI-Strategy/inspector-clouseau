//! Decisions API backend trait, deterministic offline mock, and optional HTTP client.

use std::collections::BTreeMap;
use std::sync::Mutex;

use crate::{
    error::DecisionsError,
    protocol::{DecisionAnswer, DecisionRequest, DecisionResponse, DecisionUsage},
};

#[cfg(feature = "http-client")]
use std::fmt;
#[cfg(feature = "http-client")]
use std::time::Duration;
#[cfg(feature = "http-client")]
use zeroize::Zeroizing;

#[cfg(feature = "http-client")]
use crate::protocol::GEMINI_DECISIONS_ENDPOINT;

/// Abstraction over a `gemini-decision-1` Decisions API transport.
///
/// Keeping this trait synchronous and dependency-free lets core probes and tests run 100% offline
/// using [`MockDecisionsBackend`], while production callers can opt into [`HttpDecisionsClient`]
/// via the `http-client` Cargo feature.
pub trait DecisionsBackend: Send + Sync {
    /// Evaluates a validated [`DecisionRequest`] and returns calibrated [`DecisionResponse`].
    fn decide(&self, request: &DecisionRequest) -> Result<DecisionResponse, DecisionsError>;
}

/// Deterministic offline backend for unit and integration testing.
///
/// Records every [`DecisionRequest`] it receives so tests can verify that:
/// - No canary honeytoken ever reached the backend (blocked locally before egress).
/// - All persuasive prose was stripped prior to transmission.
/// - Multimodal inline parts and batch requests match the `gemini-decision-1` schema.
#[derive(Debug, Default)]
pub struct MockDecisionsBackend {
    scripted_answers: BTreeMap<String, DecisionAnswer>,
    scripted_error: Option<DecisionsError>,
    recorded_requests: Mutex<Vec<DecisionRequest>>,
}

impl MockDecisionsBackend {
    /// Creates an empty mock backend.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a deterministic [`DecisionAnswer`] to return for a given question key.
    #[must_use]
    pub fn with_answer(mut self, key: impl Into<String>, answer: DecisionAnswer) -> Self {
        self.scripted_answers.insert(key.into(), answer);
        self
    }

    /// Configures the mock to fail with the specified [`DecisionsError`] on every call.
    #[must_use]
    pub fn failing_with(error: DecisionsError) -> Self {
        Self {
            scripted_answers: BTreeMap::new(),
            scripted_error: Some(error),
            recorded_requests: Mutex::new(Vec::new()),
        }
    }

    /// Returns a snapshot of all [`DecisionRequest`]s observed by this backend.
    #[must_use]
    pub fn recorded_requests(&self) -> Vec<DecisionRequest> {
        let guard = self
            .recorded_requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clone()
    }

    /// Returns the number of requests received by this backend.
    #[must_use]
    pub fn call_count(&self) -> usize {
        let guard = self
            .recorded_requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.len()
    }
}

impl DecisionsBackend for MockDecisionsBackend {
    fn decide(&self, request: &DecisionRequest) -> Result<DecisionResponse, DecisionsError> {
        request.validate()?;

        {
            let mut guard = self
                .recorded_requests
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.push(request.clone());
        }

        if let Some(ref err) = self.scripted_error {
            return Err(err.clone());
        }

        let mut answers = BTreeMap::new();
        for key in request.questions.keys() {
            let answer = self
                .scripted_answers
                .get(key)
                .cloned()
                .ok_or_else(|| DecisionsError::MissingAnswer { key: key.clone() })?;
            answers.insert(key.clone(), answer);
        }

        Ok(DecisionResponse {
            answers,
            usage: Some(DecisionUsage {
                prompt_tokens_by_modality: BTreeMap::from([("text".to_string(), 64)]),
                candidates_token_count: 0,
                total_token_count: 64,
            }),
        })
    }
}

/// Optional HTTP client for the live `gemini-decision-1` Decisions REST endpoint
/// (`POST https://generativelanguage.googleapis.com/v1beta/decisions`).
///
/// Enabled only when the `http-client` Cargo feature is turned on. Stores the API key in a
/// [`Zeroizing<String>`] and redacts it in [`fmt::Debug`].
#[cfg(feature = "http-client")]
pub struct HttpDecisionsClient {
    api_key: Zeroizing<String>,
    endpoint: String,
    timeout: Duration,
    agent: ureq::Agent,
}

#[cfg(feature = "http-client")]
impl fmt::Debug for HttpDecisionsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpDecisionsClient")
            .field("api_key", &"[REDACTED]")
            .field("endpoint", &self.endpoint)
            .field("timeout", &self.timeout)
            .finish()
    }
}

#[cfg(feature = "http-client")]
impl HttpDecisionsClient {
    /// Default HTTP timeout in seconds (`15s`).
    pub const DEFAULT_TIMEOUT_SECS: u64 = 15;

    /// Constructs a new HTTP client from an explicit API key (wrapped in [`Zeroizing`]).
    pub fn new(api_key: impl Into<String>) -> Result<Self, DecisionsError> {
        let key = Zeroizing::new(api_key.into().trim().to_string());
        if key.is_empty() {
            return Err(DecisionsError::MissingApiKey);
        }
        let timeout = Duration::from_secs(Self::DEFAULT_TIMEOUT_SECS);
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .build();
        Ok(Self {
            api_key: key,
            endpoint: GEMINI_DECISIONS_ENDPOINT.to_string(),
            timeout,
            agent: ureq::Agent::new_with_config(config),
        })
    }

    /// Reads `GEMINI_API_KEY` from the environment and constructs an [`HttpDecisionsClient`].
    pub fn from_env() -> Result<Self, DecisionsError> {
        let raw = std::env::var("GEMINI_API_KEY").map_err(|_| DecisionsError::MissingApiKey)?;
        Self::new(raw)
    }

    /// Overrides the target Decisions REST endpoint (e.g. for a local mock proxy or staging URL).
    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Result<Self, DecisionsError> {
        let ep = endpoint.into();
        if ep.trim().is_empty() {
            return Err(DecisionsError::InvalidConfiguration(
                "endpoint URL must be non-empty".to_string(),
            ));
        }
        self.endpoint = ep;
        Ok(self)
    }

    /// Overrides the global HTTP request timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .build();
        self.timeout = timeout;
        self.agent = ureq::Agent::new_with_config(config);
        self
    }

    /// Returns the configured endpoint URL.
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

#[cfg(feature = "http-client")]
impl DecisionsBackend for HttpDecisionsClient {
    fn decide(&self, request: &DecisionRequest) -> Result<DecisionResponse, DecisionsError> {
        request.validate()?;

        let body_json = serde_json::to_string(request)
            .map_err(|e| DecisionsError::SerializationError(e.to_string()))?;

        let mut response = self
            .agent
            .post(&self.endpoint)
            .header("x-goog-api-key", self.api_key.as_str())
            .header("content-type", "application/json")
            .send(body_json)
            .map_err(|e| DecisionsError::TransportError(e.to_string()))?;

        let response_text = response
            .body_mut()
            .read_to_string()
            .map_err(|e| DecisionsError::TransportError(e.to_string()))?;

        serde_json::from_str::<DecisionResponse>(&response_text)
            .map_err(|e| DecisionsError::SerializationError(e.to_string()))
    }
}
