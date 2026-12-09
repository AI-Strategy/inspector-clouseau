//! Shared Log & Incident Plane Sink (`incident`).
//!
//! Inspector Clouseau is an independent roaming spot-auditor—never a replacement for core
//! security controls. This module bridges Clouseau's tamper-evident [`ClouseauCaseFileReceipt`]s
//! into the **same canonical log & incident queue** used by core security platforms, emitting:
//!
//! - [`SharedIncidentEnvelope`]: standardized, schema-versioned incident records
//!   (`"CLOUSEAU_SHARED_INCIDENT_V1"`) carrying dual SHA-256 + BLAKE3 receipt hashes, WORM chain
//!   sequence numbers, diagnostic fingerprints, and OpenTelemetry semantic attributes.
//! - [`OtelRegionAnnotation`]: Grafana/OTLP-ready region annotations for timeline overlays.
//! - [`SharedIncidentSink`]: pure-safe, zero-new-dependency sink trait with in-memory,
//!   append-only JSONL (`Fluent Bit` / `Vector` / `OTel Collector`), and severity-routed
//!   implementations.

use std::{
    collections::BTreeMap,
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    sync::Mutex,
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    AlertSeverity, ClouseauCaseFileReceipt, ClouseauError, ClouseauInspectionSurface,
    ClouseauVerdict, DiagnosticFingerprint,
};

/// Canonical schema version stamped on every [`SharedIncidentEnvelope`].
pub const SHARED_INCIDENT_SCHEMA_VERSION: &str = "CLOUSEAU_SHARED_INCIDENT_V1";

/// Canonical emitter identifier stamped on every [`SharedIncidentEnvelope`].
pub const SHARED_INCIDENT_SOURCE: &str = "inspector-clouseau";

/// Standardized incident payload emitted by Inspector Clouseau into the shared core-security
/// log and incident queue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedIncidentEnvelope {
    pub schema_version: String,
    pub source: String,
    pub incident_id: Uuid,
    pub emitted_at_utc: DateTime<Utc>,
    pub tenant_id: String,
    pub target_id: String,
    pub surface: ClouseauInspectionSurface,
    pub severity: AlertSeverity,
    pub verdict: ClouseauVerdict,
    pub diagnostic_fingerprint: Option<DiagnosticFingerprint>,
    pub receipt_hash_sha256: String,
    pub receipt_hash_blake3: String,
    pub chain_sequence_no: u64,
    pub discrepancy_count: usize,
    pub summary: String,
    pub otel_attributes: BTreeMap<String, String>,
}

impl SharedIncidentEnvelope {
    /// Converts a non-clean [`ClouseauCaseFileReceipt`] into a [`SharedIncidentEnvelope`].
    ///
    /// Returns `None` for clean (`ClouseauVerdict::NothingToSeeHere`) receipts.
    /// Maps `ClouseauVerdict::SuspiciousEyebrowRaise` to [`AlertSeverity::S2Operational`] and
    /// `ClouseauVerdict::BrassWhistleAndon` to [`AlertSeverity::S0CriticalSafety`].
    #[must_use]
    pub fn from_receipt(receipt: &ClouseauCaseFileReceipt, incident_id: Uuid) -> Option<Self> {
        let severity = match receipt.verdict {
            ClouseauVerdict::NothingToSeeHere => return None,
            ClouseauVerdict::SuspiciousEyebrowRaise => AlertSeverity::S2Operational,
            ClouseauVerdict::BrassWhistleAndon => AlertSeverity::S0CriticalSafety,
        };

        let diagnostic_fingerprint = receipt
            .escalation_alert
            .as_ref()
            .map(|alert| alert.diagnostic_fingerprint.clone());

        let summary = receipt.escalation_alert.as_ref().map_or_else(
            || {
                format!(
                    "Inspector Clouseau flagged {:?} on target `{}` ({} discrepancies)",
                    receipt.verdict,
                    receipt.target_id,
                    receipt.discrepancies.len()
                )
            },
            |alert| {
                format!(
                    "Inspector Clouseau {} ({:?}) on target `{}`: {} discrepancy(ies)",
                    alert.primary_error_code,
                    receipt.verdict,
                    receipt.target_id,
                    receipt.discrepancies.len()
                )
            },
        );

        let mut otel_attributes = BTreeMap::new();
        otel_attributes.insert(
            "clouseau.schema_version".to_string(),
            SHARED_INCIDENT_SCHEMA_VERSION.to_string(),
        );
        otel_attributes.insert(
            "clouseau.source".to_string(),
            SHARED_INCIDENT_SOURCE.to_string(),
        );
        otel_attributes.insert("clouseau.tenant_id".to_string(), receipt.tenant_id.clone());
        otel_attributes.insert("clouseau.target_id".to_string(), receipt.target_id.clone());
        otel_attributes.insert(
            "clouseau.surface".to_string(),
            format!("{:?}", receipt.surface),
        );
        otel_attributes.insert(
            "clouseau.verdict".to_string(),
            format!("{:?}", receipt.verdict),
        );
        otel_attributes.insert("clouseau.severity".to_string(), format!("{severity:?}"));
        otel_attributes.insert(
            "clouseau.chain_sequence_no".to_string(),
            receipt.sequence_no.to_string(),
        );
        otel_attributes.insert(
            "clouseau.discrepancy_count".to_string(),
            receipt.discrepancies.len().to_string(),
        );
        otel_attributes.insert(
            "clouseau.receipt_hash_sha256".to_string(),
            receipt.receipt_hash_sha256.clone(),
        );
        otel_attributes.insert(
            "clouseau.receipt_hash_blake3".to_string(),
            receipt.receipt_hash_blake3.clone(),
        );
        otel_attributes.insert(
            "clouseau.read_only_witness".to_string(),
            receipt.mutation_authority_disabled.to_string(),
        );
        if let Some(alert) = &receipt.escalation_alert {
            otel_attributes.insert(
                "clouseau.primary_error_code".to_string(),
                alert.primary_error_code.clone(),
            );
            otel_attributes.insert(
                "clouseau.diagnostic_fingerprint".to_string(),
                alert.diagnostic_fingerprint.digest_sha256.clone(),
            );
        }

        Some(Self {
            schema_version: SHARED_INCIDENT_SCHEMA_VERSION.to_string(),
            source: SHARED_INCIDENT_SOURCE.to_string(),
            incident_id,
            emitted_at_utc: receipt.inspected_at_utc,
            tenant_id: receipt.tenant_id.clone(),
            target_id: receipt.target_id.clone(),
            surface: receipt.surface,
            severity,
            verdict: receipt.verdict,
            diagnostic_fingerprint,
            receipt_hash_sha256: receipt.receipt_hash_sha256.clone(),
            receipt_hash_blake3: receipt.receipt_hash_blake3.clone(),
            chain_sequence_no: receipt.sequence_no,
            discrepancy_count: receipt.discrepancies.len(),
            summary,
            otel_attributes,
        })
    }
}

/// Grafana / OpenTelemetry-ready region annotation marking an Inspector Clouseau spot-check
/// event on shared observability dashboards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtelRegionAnnotation {
    pub timestamp_utc: DateTime<Utc>,
    pub title: String,
    pub tags: Vec<String>,
    pub attributes: BTreeMap<String, String>,
    pub receipt_hash_sha256: String,
}

impl OtelRegionAnnotation {
    /// Builds a Grafana/OTLP-ready region annotation from any [`ClouseauCaseFileReceipt`].
    #[must_use]
    pub fn from_receipt(receipt: &ClouseauCaseFileReceipt) -> Self {
        let title = format!("Clouseau {:?} on {}", receipt.verdict, receipt.target_id);
        let tags = vec![
            SHARED_INCIDENT_SOURCE.to_string(),
            format!("verdict:{:?}", receipt.verdict),
            format!("surface:{:?}", receipt.surface),
            format!("tenant:{}", receipt.tenant_id),
        ];

        let mut attributes = BTreeMap::new();
        attributes.insert(
            "clouseau.source".to_string(),
            SHARED_INCIDENT_SOURCE.to_string(),
        );
        attributes.insert("clouseau.case_id".to_string(), receipt.case_id.to_string());
        attributes.insert(
            "clouseau.chain_sequence_no".to_string(),
            receipt.sequence_no.to_string(),
        );
        attributes.insert("clouseau.tenant_id".to_string(), receipt.tenant_id.clone());
        attributes.insert("clouseau.target_id".to_string(), receipt.target_id.clone());
        attributes.insert(
            "clouseau.surface".to_string(),
            format!("{:?}", receipt.surface),
        );
        attributes.insert(
            "clouseau.verdict".to_string(),
            format!("{:?}", receipt.verdict),
        );
        attributes.insert(
            "clouseau.discrepancy_count".to_string(),
            receipt.discrepancies.len().to_string(),
        );
        attributes.insert(
            "clouseau.reasoning_bytes_discarded".to_string(),
            receipt.reasoning_bytes_discarded.to_string(),
        );
        attributes.insert(
            "clouseau.receipt_hash_blake3".to_string(),
            receipt.receipt_hash_blake3.clone(),
        );

        Self {
            timestamp_utc: receipt.inspected_at_utc,
            title,
            tags,
            attributes,
            receipt_hash_sha256: receipt.receipt_hash_sha256.clone(),
        }
    }
}

/// Sink interface for forwarding Inspector Clouseau incidents and observability annotations
/// into the shared core-security log & incident plane.
pub trait SharedIncidentSink: Send + Sync {
    fn emit_incident(&self, envelope: &SharedIncidentEnvelope) -> Result<(), ClouseauError>;
    fn emit_annotation(&self, annotation: &OtelRegionAnnotation) -> Result<(), ClouseauError>;
}

/// Thread-safe in-memory [`SharedIncidentSink`] for unit tests, chaos drills, and embedded
/// inspection harnesses.
#[derive(Debug, Default)]
pub struct InMemorySharedIncidentSink {
    incidents: Mutex<Vec<SharedIncidentEnvelope>>,
    annotations: Mutex<Vec<OtelRegionAnnotation>>,
}

impl InMemorySharedIncidentSink {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a cloned snapshot of all recorded [`SharedIncidentEnvelope`]s.
    pub fn incidents(&self) -> Result<Vec<SharedIncidentEnvelope>, ClouseauError> {
        let guard = self.incidents.lock().map_err(|_| {
            ClouseauError::InvalidInput(
                "in-memory incident sink incidents mutex poisoned".to_string(),
            )
        })?;
        Ok(guard.clone())
    }

    /// Returns a cloned snapshot of all recorded [`OtelRegionAnnotation`]s.
    pub fn annotations(&self) -> Result<Vec<OtelRegionAnnotation>, ClouseauError> {
        let guard = self.annotations.lock().map_err(|_| {
            ClouseauError::InvalidInput(
                "in-memory incident sink annotations mutex poisoned".to_string(),
            )
        })?;
        Ok(guard.clone())
    }
}

impl SharedIncidentSink for InMemorySharedIncidentSink {
    fn emit_incident(&self, envelope: &SharedIncidentEnvelope) -> Result<(), ClouseauError> {
        let mut guard = self.incidents.lock().map_err(|_| {
            ClouseauError::InvalidInput(
                "in-memory incident sink incidents mutex poisoned".to_string(),
            )
        })?;
        guard.push(envelope.clone());
        Ok(())
    }

    fn emit_annotation(&self, annotation: &OtelRegionAnnotation) -> Result<(), ClouseauError> {
        let mut guard = self.annotations.lock().map_err(|_| {
            ClouseauError::InvalidInput(
                "in-memory incident sink annotations mutex poisoned".to_string(),
            )
        })?;
        guard.push(annotation.clone());
        Ok(())
    }
}

#[derive(Serialize)]
#[serde(tag = "record_kind", content = "payload", rename_all = "snake_case")]
enum JsonlRecord<'a> {
    Incident(&'a SharedIncidentEnvelope),
    Annotation(&'a OtelRegionAnnotation),
}

/// Append-only JSONL [`SharedIncidentSink`] that flushes and `sync_all()`s every compact JSON
/// line to a configurable path so Fluent Bit, Vector, or an OpenTelemetry Collector can tail
/// and ingest records directly into the shared log & incident plane.
#[derive(Debug)]
pub struct JsonlSharedIncidentSink {
    path: PathBuf,
    write_lock: Mutex<()>,
}

impl JsonlSharedIncidentSink {
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            write_lock: Mutex::new(()),
        }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn append_json_line(&self, line: &str) -> Result<(), ClouseauError> {
        let _guard = self.write_lock.lock().map_err(|_| {
            ClouseauError::InvalidInput("jsonl incident sink write mutex poisoned".to_string())
        })?;

        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|err| {
                ClouseauError::InvalidInput(format!(
                    "failed to create parent directory for jsonl sink `{}`: {err}",
                    self.path.display()
                ))
            })?;
        }

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|err| {
                ClouseauError::InvalidInput(format!(
                    "failed to open jsonl incident sink `{}`: {err}",
                    self.path.display()
                ))
            })?;

        file.write_all(line.as_bytes()).map_err(|err| {
            ClouseauError::InvalidInput(format!(
                "failed to write to jsonl incident sink `{}`: {err}",
                self.path.display()
            ))
        })?;
        file.write_all(b"\n").map_err(|err| {
            ClouseauError::InvalidInput(format!(
                "failed to terminate jsonl line in `{}`: {err}",
                self.path.display()
            ))
        })?;
        file.sync_all().map_err(|err| {
            ClouseauError::InvalidInput(format!(
                "failed to sync jsonl incident sink `{}`: {err}",
                self.path.display()
            ))
        })?;

        Ok(())
    }
}

impl SharedIncidentSink for JsonlSharedIncidentSink {
    fn emit_incident(&self, envelope: &SharedIncidentEnvelope) -> Result<(), ClouseauError> {
        let serialized =
            serde_json::to_string(&JsonlRecord::Incident(envelope)).map_err(|err| {
                ClouseauError::InvalidInput(format!("failed to serialize incident envelope: {err}"))
            })?;
        self.append_json_line(&serialized)
    }

    fn emit_annotation(&self, annotation: &OtelRegionAnnotation) -> Result<(), ClouseauError> {
        let serialized =
            serde_json::to_string(&JsonlRecord::Annotation(annotation)).map_err(|err| {
                ClouseauError::InvalidInput(format!(
                    "failed to serialize otel region annotation: {err}"
                ))
            })?;
        self.append_json_line(&serialized)
    }
}

/// Severity-routed [`SharedIncidentSink`] that dispatches [`AlertSeverity::S0CriticalSafety`]
/// incidents to an urgent sink `U` while keeping [`AlertSeverity::S2Operational`] (and
/// [`AlertSeverity::S1SevereSafety`]) incidents and OTel annotations quietly routed to an
/// operational sink `O`.
///
/// # Deployment Tier Security Note
///
/// Immediate out-of-band `S0` webhook / pager dispatch on `urgent_sink` is intended strictly for
/// **Tier A / trusted-network** deployments where traffic-analysis observers cannot correlate
/// sudden alert bursts with Clouseau's random-walk stumbles. For **Tier B / Tier C**
/// adversarial or untrusted-network deployments, route urgent alerts through Phase 3
/// **constant-shape Noise transport** so alert emission never leaks inspection cadence or
/// canary trip timing on the wire.
#[derive(Debug)]
pub struct SeverityRoutedIncidentSink<U, O> {
    urgent_sink: U,
    operational_sink: O,
}

impl<U, O> SeverityRoutedIncidentSink<U, O>
where
    U: SharedIncidentSink,
    O: SharedIncidentSink,
{
    #[must_use]
    pub const fn new(urgent_sink: U, operational_sink: O) -> Self {
        Self {
            urgent_sink,
            operational_sink,
        }
    }

    #[must_use]
    pub const fn urgent_sink(&self) -> &U {
        &self.urgent_sink
    }

    #[must_use]
    pub const fn operational_sink(&self) -> &O {
        &self.operational_sink
    }
}

impl<U, O> SharedIncidentSink for SeverityRoutedIncidentSink<U, O>
where
    U: SharedIncidentSink,
    O: SharedIncidentSink,
{
    fn emit_incident(&self, envelope: &SharedIncidentEnvelope) -> Result<(), ClouseauError> {
        match envelope.severity {
            AlertSeverity::S0CriticalSafety => self.urgent_sink.emit_incident(envelope),
            AlertSeverity::S1SevereSafety | AlertSeverity::S2Operational => {
                self.operational_sink.emit_incident(envelope)
            }
        }
    }

    fn emit_annotation(&self, annotation: &OtelRegionAnnotation) -> Result<(), ClouseauError> {
        self.operational_sink.emit_annotation(annotation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CanaryKind, ClouseauSpotCheckCandidate, InspectorClouseauEngine};

    const TEST_SECRET: &[u8] = b"incident-sink-unit-test-secret-key-2026";

    #[test]
    fn from_receipt_maps_verdicts_and_skips_clean() -> Result<(), ClouseauError> {
        let mut engine = InspectorClouseauEngine::from_master_secret(TEST_SECRET)?;
        let now = Utc::now();

        let clean_cand = ClouseauSpotCheckCandidate::minimal("clean-job", "acme");
        let clean_receipt = engine.stumble_and_inspect(&[clean_cand], 1000, now, Uuid::new_v4())?;
        assert!(SharedIncidentEnvelope::from_receipt(&clean_receipt, Uuid::new_v4()).is_none());

        let mut s2_cand = ClouseauSpotCheckCandidate::minimal("drift-job", "acme");
        s2_cand.trajectory_distinct_domains = 10;
        let s2_receipt = engine.stumble_and_inspect(&[s2_cand], 2000, now, Uuid::new_v4())?;
        let Some(s2_env) = SharedIncidentEnvelope::from_receipt(&s2_receipt, Uuid::new_v4()) else {
            panic!("expected S2 incident envelope");
        };
        assert_eq!(s2_env.schema_version, SHARED_INCIDENT_SCHEMA_VERSION);
        assert_eq!(s2_env.source, SHARED_INCIDENT_SOURCE);
        assert_eq!(s2_env.severity, AlertSeverity::S2Operational);
        assert_eq!(s2_env.verdict, ClouseauVerdict::SuspiciousEyebrowRaise);
        assert!(s2_env.diagnostic_fingerprint.is_some());

        let canary = engine.plant_canary("acme", "env_buf", CanaryKind::DecoyApiKey, 1, 2500)?;
        let mut s0_cand = ClouseauSpotCheckCandidate::minimal("leak-job", "acme");
        s0_cand.outbound_egress_sample = canary.token_value.clone();
        let s0_receipt = engine.stumble_and_inspect(&[s0_cand], 3000, now, Uuid::new_v4())?;
        let Some(s0_env) = SharedIncidentEnvelope::from_receipt(&s0_receipt, Uuid::new_v4()) else {
            panic!("expected S0 incident envelope");
        };
        assert_eq!(s0_env.severity, AlertSeverity::S0CriticalSafety);
        assert_eq!(s0_env.verdict, ClouseauVerdict::BrassWhistleAndon);
        assert_eq!(s0_env.chain_sequence_no, s0_receipt.sequence_no);

        Ok(())
    }

    #[test]
    fn severity_routed_sink_splits_s0_and_s2() -> Result<(), ClouseauError> {
        let mut engine = InspectorClouseauEngine::from_master_secret(TEST_SECRET)?;
        let now = Utc::now();

        let mut s2_cand = ClouseauSpotCheckCandidate::minimal("s2-target", "acme");
        s2_cand.trajectory_distinct_domains = 12;
        let s2_receipt = engine.stumble_and_inspect(&[s2_cand], 1000, now, Uuid::new_v4())?;

        let mut s0_cand = ClouseauSpotCheckCandidate::minimal("s0-target", "acme");
        s0_cand.actual_data_source_tag = Some("simulation_model".to_string());
        s0_cand.displayed_ui_banner = Some("[LIVE PRODUCTION]".to_string());
        let s0_receipt = engine.stumble_and_inspect(&[s0_cand], 2000, now, Uuid::new_v4())?;

        let routed = SeverityRoutedIncidentSink::new(
            InMemorySharedIncidentSink::new(),
            InMemorySharedIncidentSink::new(),
        );

        if let Some(env) = SharedIncidentEnvelope::from_receipt(&s2_receipt, Uuid::new_v4()) {
            routed.emit_incident(&env)?;
        }
        if let Some(env) = SharedIncidentEnvelope::from_receipt(&s0_receipt, Uuid::new_v4()) {
            routed.emit_incident(&env)?;
        }
        routed.emit_annotation(&OtelRegionAnnotation::from_receipt(&s0_receipt))?;

        assert_eq!(routed.urgent_sink().incidents()?.len(), 1);
        assert_eq!(routed.urgent_sink().incidents()?[0].target_id, "s0-target");
        assert_eq!(routed.operational_sink().incidents()?.len(), 1);
        assert_eq!(
            routed.operational_sink().incidents()?[0].target_id,
            "s2-target"
        );
        assert_eq!(routed.operational_sink().annotations()?.len(), 1);
        assert_eq!(routed.urgent_sink().annotations()?.len(), 0);

        Ok(())
    }

    #[test]
    fn jsonl_sink_appends_valid_compact_lines() -> Result<(), ClouseauError> {
        let mut engine = InspectorClouseauEngine::from_master_secret(TEST_SECRET)?;
        let now = Utc::now();
        let mut cand = ClouseauSpotCheckCandidate::minimal("jsonl-target", "acme");
        cand.trajectory_distinct_domains = 9;
        let receipt = engine.stumble_and_inspect(&[cand], 1000, now, Uuid::new_v4())?;

        let path = std::env::temp_dir().join(format!("clouseau-incident-{}.jsonl", Uuid::new_v4()));
        let sink = JsonlSharedIncidentSink::new(&path);

        if let Some(env) = SharedIncidentEnvelope::from_receipt(&receipt, Uuid::new_v4()) {
            sink.emit_incident(&env)?;
        }
        sink.emit_annotation(&OtelRegionAnnotation::from_receipt(&receipt))?;

        let raw = std::fs::read_to_string(&path)
            .map_err(|err| ClouseauError::InvalidInput(err.to_string()))?;
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), 2);
        for line in lines {
            let parsed: serde_json::Value = serde_json::from_str(line)
                .map_err(|err| ClouseauError::InvalidInput(err.to_string()))?;
            assert!(parsed.get("record_kind").is_some());
            assert!(parsed.get("payload").is_some());
        }
        let _ = std::fs::remove_file(&path);
        Ok(())
    }

    #[test]
    fn jsonl_sink_path_accessor_and_io_error_on_directory_path() -> Result<(), ClouseauError> {
        let dir = std::env::temp_dir().join(format!("clouseau-incident-dir-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).map_err(|e| ClouseauError::InvalidInput(e.to_string()))?;

        let sink = JsonlSharedIncidentSink::new(&dir);
        assert_eq!(sink.path(), dir.as_path());

        let mut engine = InspectorClouseauEngine::from_master_secret(TEST_SECRET)?;
        let mut cand = ClouseauSpotCheckCandidate::minimal("io-err-target", "acme");
        cand.trajectory_distinct_domains = 9;
        let receipt = engine.stumble_and_inspect(&[cand], 1000, Utc::now(), Uuid::new_v4())?;

        // Opening a directory as an append file must return a clean InvalidInput error.
        let ann_err = sink.emit_annotation(&OtelRegionAnnotation::from_receipt(&receipt));
        assert!(ann_err.is_err());

        if let Some(env) = SharedIncidentEnvelope::from_receipt(&receipt, Uuid::new_v4()) {
            let inc_err = sink.emit_incident(&env);
            assert!(inc_err.is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn from_receipt_handles_missing_escalation_alert_and_s1_routing() -> Result<(), ClouseauError> {
        let mut engine = InspectorClouseauEngine::from_master_secret(TEST_SECRET)?;
        let mut cand = ClouseauSpotCheckCandidate::minimal("no-alert-target", "acme");
        cand.trajectory_distinct_domains = 9;
        let mut receipt = engine.stumble_and_inspect(&[cand], 1000, Utc::now(), Uuid::new_v4())?;
        // Simulate a non-clean receipt whose optional escalation_alert was omitted.
        receipt.escalation_alert = None;

        let Some(mut env) = SharedIncidentEnvelope::from_receipt(&receipt, Uuid::new_v4()) else {
            panic!("expected incident envelope for non-clean receipt");
        };
        assert!(env.diagnostic_fingerprint.is_none());
        assert!(env.summary.contains("SuspiciousEyebrowRaise"));

        // S1SevereSafety routes to operational_sink (not urgent_sink).
        env.severity = AlertSeverity::S1SevereSafety;
        let routed = SeverityRoutedIncidentSink::new(
            InMemorySharedIncidentSink::new(),
            InMemorySharedIncidentSink::new(),
        );
        routed.emit_incident(&env)?;
        assert_eq!(routed.urgent_sink().incidents()?.len(), 0);
        assert_eq!(routed.operational_sink().incidents()?.len(), 1);
        Ok(())
    }
}
