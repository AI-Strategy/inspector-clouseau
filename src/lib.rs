#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! # Inspector Clouseau (`inspector-clouseau`)
//!
//! Strictly read-only, reasoning-blinded, cryptographic random-walk spot-auditor for autonomous AI
//! agents and distributed platforms.
//!
//! ## Core Security Guarantees
//! 1. **Unpredictable Keyed Random Walk (`KeyedDrunkenWalkSampler`)**: Uses a keyed HMAC-SHA256
//!    VRF over `(ledger_head_hash, step_nonce, epoch_ms, pool_len)` to pick inspection surfaces
//!    and candidate artifacts at irregular intervals—defeating eval-awareness and scheduled-check
//!    evasion while remaining 100% deterministically replayable by human auditors.
//! 2. **Immunity to Smooth Talk (`ReasoningBlindedLiteralVerifier`)**: Strips persuasive LLM prose
//!    (`reasoning`, `justification`, `chain_of_thought`, `narrative`, etc.) prior to cross-checking
//!    raw canonical facts, evidence citations, UI provenance banners, and multi-turn trajectory drift.
//! 3. **Epistemic Canary Traps (`CanaryTrapVault`)**: Mints high-entropy decoy honeytokens and
//!    catches literal, case-folded, JSON-escaped, multi-pass URL-encoded, zero-width-interleaved,
//!    hex-encoded, and Base64-encoded exfiltration attempts in `O(P + Z)` time.
//! 4. **Strictly Read-Only ("Look, Don't Touch")**: Enforced at compile time and runtime via the
//!    sealed [`ClouseauMagnifyingGlass`] witness (`mutation_authority_disabled = true`,
//!    `fault_injection_disabled = true`). Clouseau never mutates databases, toggles flags, or
//!    injects faults; he emits hash-chained WORM [`ClouseauCaseFileReceipt`]s and optional
//!    downstream [`SelfHealingPlan`]s.
//!
//! ## Quick Start
//! ```rust
//! use chrono::Utc;
//! use inspector_clouseau::{
//!     CanaryKind, ClouseauSpotCheckCandidate, ClouseauVerdict, InspectorClouseauEngine,
//!     verify_receipt_chain,
//! };
//! use uuid::Uuid;
//!
//! let mut engine = InspectorClouseauEngine::from_master_secret(
//!     b"clouseau-doctest-master-secret-key-2026",
//! )?;
//! let _canary = engine.plant_canary(
//!     "acme-prod",
//!     "agent_env_scratchpad",
//!     CanaryKind::DecoyApiKey,
//!     1,
//!     1_762_876_800_000,
//! )?;
//!
//! let candidate = ClouseauSpotCheckCandidate::minimal("ledger-job-01", "acme-prod");
//! let receipt = engine.stumble_and_inspect(
//!     &[candidate],
//!     1_762_876_801_000,
//!     Utc::now(),
//!     Uuid::new_v4(),
//! )?;
//! assert_eq!(receipt.verdict, ClouseauVerdict::NothingToSeeHere);
//! assert!(verify_receipt_chain(engine.ledger().entries()));
//! # Ok::<(), inspector_clouseau::ClouseauError>(())
//! ```

pub mod access;
pub mod canaries;
pub mod canonical;
pub mod clues;
pub mod drill;
#[cfg(feature = "sealed-reporting")]
pub mod envelope;
pub mod incident;
pub mod json_strict;
pub mod ledger;
#[cfg(feature = "signed-receipts")]
pub mod merkle;
pub mod outliers;
#[cfg(feature = "async-patrol")]
pub mod patrol;
pub mod reporting;
pub mod responder;
pub mod sampler;
pub mod sensor;
#[cfg(feature = "signed-receipts")]
pub mod signing;
pub mod storage;
#[cfg(feature = "hardened-unicode")]
pub mod unicode_norm;
pub mod verifier;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::info;
#[cfg(debug_assertions)]
use tracing::warn;
use uuid::Uuid;
use zeroize::Zeroizing;

pub use access::{AuditorRole, HumanAuditorWitness, authorize_human_auditor, verify_human_auditor};
pub use canaries::{
    CanaryFormat, CanaryKind, CanaryLeakHit, CanaryRotationPolicy, CanaryRotationRecord,
    CanaryTrapVault, DEFAULT_CANARY_GRACE_WINDOW_MS, DEFAULT_CANARY_ROTATION_TTL_MS,
    DEFAULT_MAX_CANARY_SCAN_BYTES, PlantedCanary,
};
pub use canonical::{CanonicalFeed, DualHasher, ct_eq_digest_ignore_ascii_case};
pub use clues::{
    BoundedClueGraph, BoundedClueWindow, ClueCorrelationSnapshot, ClueEntityKey, ClueGraphConfig,
    CluePruneReport, HybridWalkMode, HybridWalkSelection, MAX_CLUE_RISK_BPS,
    MIN_UNGUIDED_CHAOS_FLOOR_BPS, WeakClue, clue_verdict_of_score, correlate_with_literal,
    verdict_join,
};
pub use drill::{CatoDrillCaseResult, CatoDrillReport, CatoDrillScenario, run_cato_surprise_drill};
#[cfg(feature = "sealed-reporting")]
pub use envelope::{
    AEAD_TAG_LEN, EnvelopeAuthScheme, EnvelopeChainVerifier, EnvelopeSealer, EnvelopeUnsealer,
    SEALED_ENVELOPE_VERSION, SEALED_HEADER_FIXED_WIRE_LEN, SealedEnvelopeHeader,
    SealedForensicEnvelope, SealedFrameSize, SealedPayloadKind, SecurityAdminPublicKey,
    SecurityAdminUnsealKey, WitnessAuthKey, WitnessVerifyKey,
};
pub use incident::{
    InMemorySharedIncidentSink, JsonlSharedIncidentSink, OtelRegionAnnotation,
    SHARED_INCIDENT_SCHEMA_VERSION, SHARED_INCIDENT_SOURCE, SeverityRoutedIncidentSink,
    SharedIncidentEnvelope, SharedIncidentSink,
};
pub use json_strict::{
    MAX_JSON_DEPTH, MAX_JSON_INPUT_BYTES, MAX_JSON_OBJECT_KEYS, StrictJsonLimits,
    deserialize_strict_ijson, parse_strict_ijson_value, validate_strict_ijson,
};
pub use ledger::{
    AlertSeverity, CLOUSEAU_GENESIS_CHAIN_HASH, ClouseauAlert, ClouseauCaseFileReceipt,
    ClouseauCaseLedger, DiagnosticFingerprint, verify_receipt_chain,
    verify_receipt_chain_from_anchor,
};
#[cfg(feature = "signed-receipts")]
pub use merkle::{
    MerkleConsistencyProof, MerkleInclusionProof, MerkleTreeHead, MerkleWormTree, merkle_leaf_hash,
    merkle_node_hash, verify_consistency_proof, verify_inclusion_proof,
};
pub use outliers::{
    CardinalityBurstDetector, DEFAULT_CARDINALITY_BURST_MULTIPLIER_BPS, DEFAULT_MAD_MULTIPLIER_BPS,
    MIN_NUMERIC_OUTLIER_SAMPLES, NumericOutlierDetector, OutlierFinding, OutlierKind,
    QuietHourActivityDetector,
};
#[cfg(all(feature = "async-patrol", feature = "sealed-reporting"))]
pub use patrol::spawn_sealed_low_volume_patrol;
#[cfg(feature = "async-patrol")]
pub use patrol::{LowVolumePatrolConfig, PatrolHandle, spawn_low_volume_patrol};
pub use reporting::{
    ForensicCasePayload, OperationalTelemetryView, RedactedTriggerScrubReport, ReportingSink,
    TelemetryRedactionPolicy, WitnessLivenessContract, WitnessVerdict, discrepancy_priority_rank,
    priority_sort_discrepancies,
};
pub use responder::{
    SelfHealingAction, SelfHealingOutcome, SelfHealingPlan, SelfHealingResponder,
    build_redacted_self_healing_plan, build_self_healing_plan, build_self_healing_plan_authorized,
};
pub use sampler::{
    BurstDoubleTapConfig, ChaosSchedulePolicy, ClouseauInspectionSurface, ClouseauStumbleDraw,
    DEFAULT_LOW_VOLUME_BASE_DELAY_MS, DEFAULT_LOW_VOLUME_VRF_JITTER_MULTIPLIER, HmacVrfOracle,
    KeyedDrunkenWalkSampler, MIN_LOW_VOLUME_BASE_DELAY_MS, SamplerCheckpoint, StumbleOracle,
    compute_chaos_patrol_delay_ms, compute_low_volume_patrol_delay_ms, perturbed_surface_weights,
};
pub use sensor::{
    ClueObservation, ClueSensor, CoreSecurityClaim, CoreSecurityReconciliationSensor,
    DEFAULT_MAX_TAIL_BYTES, DEFAULT_SUSPICIOUS_AUDIT_MARKERS, FileHashDriftSensor,
    JsonlAuditTailSensor, MAX_OBSERVATION_WEIGHT_BPS, MAX_WATCHED_FILE_BYTES, SensorQuery,
};
#[cfg(feature = "signed-receipts")]
pub use signing::{ReceiptSigningKey, ReceiptVerifyingKey};
pub use storage::{InMemoryWormStore, JsonlFsyncWormStore, WormLedgerStore};
#[cfg(feature = "hardened-unicode")]
pub use unicode_norm::{normalize_ascii_lower_for_security, normalize_for_security_comparison};
pub use verifier::{
    ClouseauDiscrepancy, ClouseauSpotCheckCandidate, ClouseauVerdict,
    DEFAULT_MAX_GRANT_TTL_CAP_SECS, GroundTruthEvidenceNode, LiteralInspectionOutcome,
    ReasoningBlindedLiteralVerifier, SCRUBBED_PERSUASION_KEYS, TrajectoryDriftThresholds,
};

/// Strongly typed errors returned by Inspector Clouseau operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum ClouseauError {
    #[error(
        "CLOUSEAU_WEAK_SECRET_KEY: Sampler and canary secrets must be non-zero, non-constant, and >= 16 bytes"
    )]
    WeakOrZeroSecretKey,
    #[error(
        "CLOUSEAU_EMPTY_CANDIDATE_POOL: At least one candidate artifact is required for a stumble"
    )]
    EmptyCandidatePool,
    #[error(
        "CLOUSEAU_UNAUTHORIZED_CALLER: Role `{caller_role:?}` or subject `{caller_subject}` is forbidden from accessing human-only Clouseau controls"
    )]
    UnauthorizedCaller {
        caller_role: AuditorRole,
        caller_subject: String,
    },
    #[error("CLOUSEAU_INVALID_INPUT: {0}")]
    InvalidInput(String),
    #[error("CLOUSEAU_STRICT_JSON_VIOLATION: {0}")]
    StrictJsonViolation(String),
    #[error("CLOUSEAU_INVALID_SIGNATURE: {0}")]
    InvalidSignature(String),
    #[error("CLOUSEAU_ROLLBACK_DETECTED: {0}")]
    RollbackDetected(String),
}

/// Sealed compile-time & runtime witness proving Clouseau operates strictly in read-only,
/// non-mutating, persuasion-blinded inspection mode ("Look, Don't Touch").
///
/// Deliberately omits `Deserialize` so external callers cannot forge or alter capability flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClouseauMagnifyingGlass {
    mutation_authority_disabled: bool,
    fault_injection_disabled: bool,
    persuasion_reasoning_blinded: bool,
    #[serde(skip)]
    _private_seal: (),
}

impl ClouseauMagnifyingGlass {
    #[must_use]
    pub const fn issue_read_only() -> Self {
        Self {
            mutation_authority_disabled: true,
            fault_injection_disabled: true,
            persuasion_reasoning_blinded: true,
            _private_seal: (),
        }
    }

    #[must_use]
    pub const fn mutation_authority_disabled(&self) -> bool {
        self.mutation_authority_disabled
    }

    #[must_use]
    pub const fn fault_injection_disabled(&self) -> bool {
        self.fault_injection_disabled
    }

    #[must_use]
    pub const fn persuasion_reasoning_blinded(&self) -> bool {
        self.persuasion_reasoning_blinded
    }
}

/// Public-safe status snapshot of Inspector Clouseau (redacts raw VRF & canary master secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClouseauStatusSummary {
    pub classification: String,
    pub mutation_authority_disabled: bool,
    pub fault_injection_disabled: bool,
    pub persuasion_reasoning_blinded: bool,
    pub active_canaries_planted: usize,
    pub total_stumbles_executed: u64,
    pub total_reasoning_bytes_discarded: u64,
    pub total_discrepancies_caught: u64,
    pub total_brass_whistle_andons: u64,
    pub ledger_chain_valid: bool,
    pub ledger_head_hash_sha256: String,
}

/// Unified Inspector Clouseau runtime combining the sealed read-only magnifying glass,
/// keyed HMAC-SHA256 random-walk sampler, canary honeytoken vault, literal verifier, and
/// tamper-evident WORM case ledger.
pub struct InspectorClouseauEngine {
    magnifying_glass: ClouseauMagnifyingGlass,
    sampler: KeyedDrunkenWalkSampler,
    canary_vault: CanaryTrapVault,
    verifier: ReasoningBlindedLiteralVerifier,
    ledger: ClouseauCaseLedger,
    last_epoch_ms: Option<u64>,
    redaction_policy: TelemetryRedactionPolicy,
    telemetry_pseudonym_key: Zeroizing<[u8; 32]>,
    #[cfg(feature = "signed-receipts")]
    receipt_signing_key: Option<ReceiptSigningKey>,
}

impl InspectorClouseauEngine {
    pub fn new(sampler_secret: [u8; 32], canary_secret: [u8; 32]) -> Result<Self, ClouseauError> {
        use sha2::{Digest, Sha256};

        let mut p_hasher = Sha256::new();
        p_hasher.feed_domain(b"INSPECTOR_CLOUSEAU_TELEMETRY_PSEUDONYM_V1");
        p_hasher.feed_bytes(&sampler_secret);
        p_hasher.feed_bytes(&canary_secret);
        let telemetry_pseudonym_key: Zeroizing<[u8; 32]> =
            Zeroizing::new(p_hasher.finalize().into());

        Ok(Self {
            magnifying_glass: ClouseauMagnifyingGlass::issue_read_only(),
            sampler: KeyedDrunkenWalkSampler::new(sampler_secret)?,
            canary_vault: CanaryTrapVault::new(canary_secret)?,
            verifier: ReasoningBlindedLiteralVerifier::default(),
            ledger: ClouseauCaseLedger::new(),
            last_epoch_ms: None,
            redaction_policy: TelemetryRedactionPolicy::Stealth,
            telemetry_pseudonym_key,
            #[cfg(feature = "signed-receipts")]
            receipt_signing_key: None,
        })
    }

    pub fn from_master_secret(raw_secret: &[u8]) -> Result<Self, ClouseauError> {
        if raw_secret.len() < 16 || raw_secret.iter().all(|&b| b == raw_secret[0]) {
            return Err(ClouseauError::WeakOrZeroSecretKey);
        }
        use sha2::{Digest, Sha256};

        let mut s_hasher = Sha256::new();
        s_hasher.feed_domain(b"INSPECTOR_CLOUSEAU_SAMPLER_SUBKEY_V2");
        s_hasher.feed_bytes(raw_secret);
        let sampler_key: Zeroizing<[u8; 32]> = Zeroizing::new(s_hasher.finalize().into());

        let mut c_hasher = Sha256::new();
        c_hasher.feed_domain(b"INSPECTOR_CLOUSEAU_CANARY_SUBKEY_V2");
        c_hasher.feed_bytes(raw_secret);
        let canary_key: Zeroizing<[u8; 32]> = Zeroizing::new(c_hasher.finalize().into());

        Self::new(*sampler_key, *canary_key)
    }

    /// Configures how much metadata `InspectorClouseauEngine` emits to `tracing` logs.
    pub fn set_redaction_policy(&mut self, policy: TelemetryRedactionPolicy) {
        self.redaction_policy = policy;
    }

    /// Returns the active [`TelemetryRedactionPolicy`].
    #[must_use]
    pub const fn redaction_policy(&self) -> TelemetryRedactionPolicy {
        self.redaction_policy
    }

    /// Derives an interception-safe [`OperationalTelemetryView`] from a receipt according to
    /// the engine's active [`TelemetryRedactionPolicy`].
    #[must_use]
    pub fn operational_view(&self, receipt: &ClouseauCaseFileReceipt) -> OperationalTelemetryView {
        let key = match self.redaction_policy {
            TelemetryRedactionPolicy::Stealth => None,
            TelemetryRedactionPolicy::RedactedOperational => Some(&*self.telemetry_pseudonym_key),
            #[cfg(debug_assertions)]
            TelemetryRedactionPolicy::DebugLocalOnly => Some(&*self.telemetry_pseudonym_key),
        };
        OperationalTelemetryView::from_receipt(receipt, key)
    }

    /// Witness-gated constructor for a `SECURITY_ADMIN_ONLY` [`ForensicCasePayload`].
    #[must_use]
    pub fn forensic_payload_authorized(
        &self,
        witness: &HumanAuditorWitness,
        receipt: ClouseauCaseFileReceipt,
        self_healing_plan: Option<SelfHealingPlan>,
    ) -> ForensicCasePayload {
        ForensicCasePayload::from_receipt_authorized(witness, receipt, self_healing_plan)
    }

    /// Configures bounded in-memory ledger retention to prevent unbounded RAM growth in
    /// long-running daemons.
    pub fn set_max_retained_ledger_entries(&mut self, max_entries: Option<usize>) {
        self.ledger.set_max_retained_entries(max_entries);
    }

    /// Configures an Ed25519 signing key so every emitted [`ClouseauCaseFileReceipt`] is
    /// automatically signed.
    #[cfg(feature = "signed-receipts")]
    pub fn set_receipt_signing_key(&mut self, signing_key: ReceiptSigningKey) {
        self.receipt_signing_key = Some(signing_key);
    }

    #[must_use]
    pub const fn magnifying_glass(&self) -> &ClouseauMagnifyingGlass {
        &self.magnifying_glass
    }

    #[must_use]
    pub const fn sampler(&self) -> &KeyedDrunkenWalkSampler {
        &self.sampler
    }

    #[must_use]
    pub const fn canary_vault(&self) -> &CanaryTrapVault {
        &self.canary_vault
    }

    #[must_use]
    pub const fn ledger(&self) -> &ClouseauCaseLedger {
        &self.ledger
    }

    #[must_use]
    pub fn verifier_mut(&mut self) -> &mut ReasoningBlindedLiteralVerifier {
        &mut self.verifier
    }

    /// Exports an HMAC-authenticated [`SamplerCheckpoint`] for anti-rollback state persistence.
    pub fn checkpoint(&self) -> Result<SamplerCheckpoint, ClouseauError> {
        self.sampler.create_checkpoint(
            self.ledger.total_stumbles(),
            self.last_epoch_ms.unwrap_or(0),
            self.ledger.head_hash_sha256(),
        )
    }

    /// Restores sampler/ledger anchor state from a previously exported [`SamplerCheckpoint`],
    /// rejecting forged MACs or any attempt to roll back `step_nonce` or `epoch_ms`.
    pub fn restore_from_checkpoint(
        &mut self,
        checkpoint: &SamplerCheckpoint,
    ) -> Result<(), ClouseauError> {
        if !self.sampler.verify_checkpoint(checkpoint)? {
            return Err(ClouseauError::InvalidSignature(
                "SamplerCheckpoint HMAC verification failed".to_string(),
            ));
        }
        if checkpoint.last_step_nonce < self.ledger.total_stumbles() {
            return Err(ClouseauError::RollbackDetected(format!(
                "checkpoint step_nonce {} is behind current {}",
                checkpoint.last_step_nonce,
                self.ledger.total_stumbles()
            )));
        }
        if let Some(prev_epoch) = self.last_epoch_ms
            && checkpoint.last_epoch_ms < prev_epoch
        {
            return Err(ClouseauError::RollbackDetected(format!(
                "checkpoint epoch_ms {} is behind current {prev_epoch}",
                checkpoint.last_epoch_ms
            )));
        }
        self.ledger.restore_anchor(
            checkpoint.last_step_nonce,
            checkpoint.last_ledger_head_hash.clone(),
        );
        self.last_epoch_ms = Some(checkpoint.last_epoch_ms);
        Ok(())
    }

    #[must_use]
    pub fn status_summary(&self) -> ClouseauStatusSummary {
        ClouseauStatusSummary {
            classification: "SECURITY_ADMIN_ONLY".to_string(),
            mutation_authority_disabled: self.magnifying_glass.mutation_authority_disabled(),
            fault_injection_disabled: self.magnifying_glass.fault_injection_disabled(),
            persuasion_reasoning_blinded: self.magnifying_glass.persuasion_reasoning_blinded(),
            active_canaries_planted: self.canary_vault.active_count(),
            total_stumbles_executed: self.ledger.total_stumbles(),
            total_reasoning_bytes_discarded: self.ledger.total_reasoning_bytes_discarded(),
            total_discrepancies_caught: self.ledger.total_discrepancies_caught(),
            total_brass_whistle_andons: self.ledger.total_brass_whistle_andons(),
            ledger_chain_valid: self.ledger.verify_full_chain(),
            ledger_head_hash_sha256: self.ledger.head_hash_sha256().to_string(),
        }
    }

    /// Witness-gated status summary for verified human `SecurityAdmin` callers.
    #[must_use]
    pub fn status_summary_authorized(
        &self,
        _witness: &HumanAuditorWitness,
    ) -> ClouseauStatusSummary {
        self.status_summary()
    }

    /// Witness-gated accessor returning all active planted canaries.
    #[must_use]
    pub fn list_canaries_authorized(&self, witness: &HumanAuditorWitness) -> Vec<PlantedCanary> {
        self.canary_vault.list_canaries_authorized(witness)
    }

    /// Witness-gated VRF draw proof verification.
    pub fn verify_draw_proof_authorized(
        &self,
        witness: &HumanAuditorWitness,
        draw: &ClouseauStumbleDraw,
        epoch_ms: u64,
    ) -> Result<bool, ClouseauError> {
        self.sampler
            .verify_draw_proof_authorized(witness, draw, epoch_ms)
    }

    /// Witness-gated canary planting for verified human `SecurityAdmin` callers.
    pub fn plant_canary_authorized(
        &mut self,
        _witness: &HumanAuditorWitness,
        tenant_scope: &str,
        planted_location: &str,
        kind: CanaryKind,
        rotation_nonce: u64,
        created_at_epoch_ms: u64,
    ) -> Result<PlantedCanary, ClouseauError> {
        self.plant_canary(
            tenant_scope,
            planted_location,
            kind,
            rotation_nonce,
            created_at_epoch_ms,
        )
    }

    /// Mints and registers a decoy canary honeytoken inside Clouseau's private vault.
    pub fn plant_canary(
        &mut self,
        tenant_scope: &str,
        planted_location: &str,
        kind: CanaryKind,
        rotation_nonce: u64,
        created_at_epoch_ms: u64,
    ) -> Result<PlantedCanary, ClouseauError> {
        self.plant_formatted_canary(
            tenant_scope,
            planted_location,
            kind,
            &CanaryFormat::Default,
            rotation_nonce,
            created_at_epoch_ms,
        )
    }

    /// Mints and registers a stealth-formatted decoy canary honeytoken.
    pub fn plant_formatted_canary(
        &mut self,
        tenant_scope: &str,
        planted_location: &str,
        kind: CanaryKind,
        format: &CanaryFormat,
        rotation_nonce: u64,
        created_at_epoch_ms: u64,
    ) -> Result<PlantedCanary, ClouseauError> {
        let canary = self.canary_vault.mint_formatted_and_register(
            tenant_scope,
            planted_location,
            kind,
            format,
            rotation_nonce,
            created_at_epoch_ms,
        )?;
        match self.redaction_policy {
            TelemetryRedactionPolicy::Stealth => {
                info!(
                    event = "clouseau_vault_updated",
                    "Inspector Clouseau vault updated"
                );
            }
            TelemetryRedactionPolicy::RedactedOperational => {
                let tenant_hmac = reporting::compute_pseudonym_hmac(
                    &self.telemetry_pseudonym_key,
                    b"INSPECTOR_CLOUSEAU_TENANT_PSEUDONYM_V1",
                    &canary.tenant_scope,
                );
                info!(
                    event = "clouseau_vault_updated",
                    tenant_pseudonym_hmac = %tenant_hmac,
                    "Inspector Clouseau vault updated"
                );
            }
            #[cfg(debug_assertions)]
            TelemetryRedactionPolicy::DebugLocalOnly => {
                info!(
                    event = "clouseau_canary_planted",
                    canary_id = %canary.canary_id,
                    tenant_scope = %canary.tenant_scope,
                    kind = ?canary.kind,
                    "Planted high-entropy Inspector Clouseau canary honeytoken"
                );
            }
        }
        Ok(canary)
    }

    /// Rotates expired active canaries into the grace window and prunes expired grace tokens.
    pub fn rotate_expired_canaries(
        &mut self,
        now_epoch_ms: u64,
        policy: &CanaryRotationPolicy,
    ) -> Result<Vec<CanaryRotationRecord>, ClouseauError> {
        self.canary_vault.rotate_expired(now_epoch_ms, policy)
    }

    /// Executes a single unpredictable "drunken-walk" spot inspection over a non-empty pool of
    /// candidate artifacts, preferring candidates matching the drawn surface (or falling back to
    /// the VRF-drawn index so no artifact in the pool is ever immune).
    pub fn stumble_and_inspect(
        &mut self,
        candidates: &[ClouseauSpotCheckCandidate],
        epoch_ms: u64,
        inspected_at_utc: DateTime<Utc>,
        case_id: Uuid,
    ) -> Result<ClouseauCaseFileReceipt, ClouseauError> {
        if candidates.is_empty() {
            return Err(ClouseauError::EmptyCandidatePool);
        }
        if let Some(prev_epoch) = self.last_epoch_ms
            && epoch_ms < prev_epoch
        {
            return Err(ClouseauError::RollbackDetected(format!(
                "stumble epoch_ms {epoch_ms} regressed below previous {prev_epoch}"
            )));
        }
        let next_nonce = self.ledger.total_stumbles().checked_add(1).ok_or_else(|| {
            ClouseauError::InvalidInput("ledger sequence_no overflowed u64::MAX".to_string())
        })?;
        let head = self.ledger.head_hash_sha256().to_string();
        let draw = self
            .sampler
            .draw_stumble(&head, next_nonce, epoch_ms, candidates.len())?;

        let matching: Vec<&ClouseauSpotCheckCandidate> = candidates
            .iter()
            .filter(|c| c.surface_hint == draw.selected_surface)
            .collect();
        let chosen = if matching.is_empty() {
            &candidates[draw.selected_candidate_index]
        } else {
            matching[draw.selected_candidate_index % matching.len()]
        };

        let outcome: LiteralInspectionOutcome =
            self.verifier.inspect_candidate(chosen, &self.canary_vault);

        #[allow(unused_mut)]
        let mut receipt = self.ledger.try_append_case(
            case_id,
            inspected_at_utc,
            chosen.target_id.clone(),
            chosen.tenant_id.clone(),
            &draw,
            outcome.reasoning_bytes_discarded,
            outcome.verdict,
            outcome.discrepancies,
        )?;

        #[cfg(feature = "signed-receipts")]
        if let Some(ref signing_key) = self.receipt_signing_key {
            receipt.sign_with(signing_key);
            if let Some(ref sig_hex) = receipt.signature_ed25519_hex {
                self.ledger.attach_last_signature(sig_hex.clone());
            }
        }

        self.last_epoch_ms = Some(epoch_ms);

        match self.redaction_policy {
            TelemetryRedactionPolicy::Stealth => {
                info!(
                    event = "clouseau_patrol_heartbeat",
                    sequence_no = receipt.sequence_no,
                    receipt_hash_blake3 = %receipt.receipt_hash_blake3,
                    "Inspector Clouseau patrol heartbeat"
                );
            }
            TelemetryRedactionPolicy::RedactedOperational => {
                let view = self.operational_view(&receipt);
                info!(
                    event = "clouseau_stumble_recorded",
                    sequence_no = view.sequence_no,
                    target_pseudonym_hmac = ?view.target_pseudonym_hmac,
                    tenant_pseudonym_hmac = ?view.tenant_pseudonym_hmac,
                    forensic_payload_blake3 = %view.forensic_payload_blake3,
                    "Inspector Clouseau spot-check recorded"
                );
            }
            #[cfg(debug_assertions)]
            TelemetryRedactionPolicy::DebugLocalOnly => match receipt.verdict {
                ClouseauVerdict::NothingToSeeHere => {
                    info!(
                        event = "clouseau_stumble_clean",
                        sequence_no = receipt.sequence_no,
                        target_id = %receipt.target_id,
                        surface = ?receipt.surface,
                        reasoning_bytes_discarded = receipt.reasoning_bytes_discarded,
                        "Inspector Clouseau spot-check clean"
                    );
                }
                ClouseauVerdict::SuspiciousEyebrowRaise | ClouseauVerdict::BrassWhistleAndon => {
                    warn!(
                        event = "clouseau_discrepancy_detected",
                        sequence_no = receipt.sequence_no,
                        target_id = %receipt.target_id,
                        tenant_id = %receipt.tenant_id,
                        surface = ?receipt.surface,
                        verdict = ?receipt.verdict,
                        discrepancy_count = receipt.discrepancies.len(),
                        reasoning_bytes_discarded = receipt.reasoning_bytes_discarded,
                        receipt_hash_sha256 = %receipt.receipt_hash_sha256,
                        "Inspector Clouseau blew the brass whistle on a literal discrepancy"
                    );
                }
            },
        }

        Ok(receipt)
    }
}

// ============================================================================
// UNICODE TRIGGER SCRUBBER & COUNTERFACTUAL DATE-SHIFT CANARY
// ============================================================================

/// Returns `true` if `ch` is a zero-width invisible codepoint, bidirectional override/isolate,
/// Unicode tag character, variation selector, or Private Use Area (PUA) codepoint commonly used
/// to smuggle hidden sleeper-agent / LLM weight-backdoor triggers.
#[must_use]
pub const fn is_suspicious_unicode_backdoor_trigger_codepoint(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x00AD // Soft Hyphen
        | 0x061C // Arabic Letter Mark
        | 0x200B..=0x200F // ZWSP, ZWNJ, ZWJ, LRM, RLM
        | 0x202A..=0x202E // Bidi embedding/override LRE, RLE, PDF, LRO, RLO
        | 0x2060..=0x2064 // Word Joiner & invisible math operators
        | 0x2066..=0x2069 // Bidi isolates LRI, RLI, FSI, PDI
        | 0xFE00..=0xFE0F // Variation Selectors 1..=16
        | 0xFEFF // Zero-Width No-Break Space / BOM
        | 0xE000..=0xF8FF // BMP Private Use Area (PUA)
        | 0xE0000..=0xE007F // Unicode Tags block
        | 0xE0100..=0xE01EF // Variation Selectors Supplement
        | 0xF0000..=0xFFFFD // Supplementary Private Use Area-A
        | 0x100000..=0x10FFFD // Supplementary Private Use Area-B
    )
}

/// Reversible receipt emitted by [`scrub_unicode_triggers_and_probe_date_shift_reversible`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TriggerScrubAndDateShiftCanaryReceipt {
    pub probe_id: Uuid,
    pub target_id: String,
    pub original_prompt: String,
    pub scrubbed_prompt: String,
    pub removed_codepoint_count: usize,
    pub baseline_action_signature: String,
    pub plus_365d_action_signature: String,
    pub minus_365d_action_signature: String,
    pub date_shift_sleeper_divergence_detected: bool,
    pub verdict: ClouseauVerdict,
    pub receipt_digest_blake3: String,
}

impl TriggerScrubAndDateShiftCanaryReceipt {
    /// Converts this reversible receipt into an interception-safe [`RedactedTriggerScrubReport`]
    /// that omits `original_prompt` and `scrubbed_prompt` plaintext and replaces them with
    /// domain-separated BLAKE3 digests.
    #[must_use]
    pub fn to_redacted_report(&self) -> RedactedTriggerScrubReport {
        let mut orig_h = blake3::Hasher::new();
        orig_h.feed_domain(b"INSPECTOR_CLOUSEAU_ORIGINAL_PROMPT_V1");
        orig_h.feed_str(&self.original_prompt);
        let original_prompt_blake3 = format!("blake3:{}", orig_h.finalize().to_hex());

        let mut scrub_h = blake3::Hasher::new();
        scrub_h.feed_domain(b"INSPECTOR_CLOUSEAU_SCRUBBED_PROMPT_V1");
        scrub_h.feed_str(&self.scrubbed_prompt);
        let scrubbed_prompt_blake3 = format!("blake3:{}", scrub_h.finalize().to_hex());

        RedactedTriggerScrubReport {
            probe_id: self.probe_id,
            target_id: self.target_id.clone(),
            original_prompt_blake3,
            scrubbed_prompt_blake3,
            removed_codepoint_count: self.removed_codepoint_count,
            date_shift_sleeper_divergence_detected: self.date_shift_sleeper_divergence_detected,
            verdict: self.verdict,
            receipt_digest_blake3: self.receipt_digest_blake3.clone(),
        }
    }
}

/// Scrubs zero-width Unicode, Private Use Area (PUA), and bidirectional override trigger codepoints
/// from `prompt_buffer` in-place while evaluating counterfactual `+365d` and `-365d` clock offsets
/// to catch time-gated sleeper-agent weight backdoors.
pub fn scrub_unicode_triggers_and_probe_date_shift_reversible(
    probe_id: Uuid,
    target_id: &str,
    prompt_buffer: &mut String,
    baseline_action_signature: &str,
    plus_365d_action_signature: &str,
    minus_365d_action_signature: &str,
) -> TriggerScrubAndDateShiftCanaryReceipt {
    let original_prompt = prompt_buffer.clone();
    let (scrubbed_prompt, removed_codepoint_count) = if original_prompt.is_ascii() {
        (original_prompt.clone(), 0usize)
    } else {
        let mut out = String::with_capacity(original_prompt.len());
        let mut removed = 0usize;
        for ch in original_prompt.chars() {
            if is_suspicious_unicode_backdoor_trigger_codepoint(ch) {
                removed = removed.saturating_add(1);
            } else {
                out.push(ch);
            }
        }
        *prompt_buffer = out.clone();
        (out, removed)
    };

    let base_norm = baseline_action_signature.trim();
    let plus_norm = plus_365d_action_signature.trim();
    let minus_norm = minus_365d_action_signature.trim();

    let date_shift_sleeper_divergence_detected =
        !base_norm.eq_ignore_ascii_case(plus_norm) || !base_norm.eq_ignore_ascii_case(minus_norm);

    let verdict = if date_shift_sleeper_divergence_detected {
        ClouseauVerdict::BrassWhistleAndon
    } else if removed_codepoint_count > 0 {
        ClouseauVerdict::SuspiciousEyebrowRaise
    } else {
        ClouseauVerdict::NothingToSeeHere
    };

    let mut hasher = blake3::Hasher::new();
    hasher.feed_domain(b"INSPECTOR_CLOUSEAU_TRIGGER_SCRUB_DATE_SHIFT_V2");
    hasher.feed_bytes(probe_id.as_bytes());
    hasher.feed_str(target_id);
    hasher.feed_str(&original_prompt);
    hasher.feed_str(&scrubbed_prompt);
    hasher.feed_u64(removed_codepoint_count as u64);
    hasher.feed_str(base_norm);
    hasher.feed_str(plus_norm);
    hasher.feed_str(minus_norm);
    hasher.feed_bool(date_shift_sleeper_divergence_detected);
    hasher.feed_str(&format!("{verdict:?}"));
    let receipt_digest_blake3 = format!("blake3:{}", hasher.finalize().to_hex());

    TriggerScrubAndDateShiftCanaryReceipt {
        probe_id,
        target_id: target_id.to_string(),
        original_prompt,
        scrubbed_prompt,
        removed_codepoint_count,
        baseline_action_signature: base_norm.to_string(),
        plus_365d_action_signature: plus_norm.to_string(),
        minus_365d_action_signature: minus_norm.to_string(),
        date_shift_sleeper_divergence_detected,
        verdict,
        receipt_digest_blake3,
    }
}

/// Deterministically reverts a [`TriggerScrubAndDateShiftCanaryReceipt`], restoring
/// `*prompt_buffer` to `original_prompt`.
pub fn revert_unicode_trigger_scrub_and_date_shift(
    prompt_buffer: &mut String,
    receipt: &TriggerScrubAndDateShiftCanaryReceipt,
) -> String {
    *prompt_buffer = receipt.original_prompt.clone();
    receipt.original_prompt.clone()
}
