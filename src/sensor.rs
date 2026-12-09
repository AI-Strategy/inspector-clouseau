//! Zero-privilege, strictly read-only passive `ClueSensor` trait and built-in sensors.
//!
//! Enforces Inspector Clouseau's core "Look, Don't Touch" invariant:
//! - Strictly read-only pull sampling (never opens files for writing, never binds inbound ports,
//!   never requests host privilege escalation).
//! - Every built-in sensor verifies [`ClouseauMagnifyingGlass::mutation_authority_disabled()`]
//!   before performing any I/O or comparison.
//! - Bounded file reads (`MAX_WATCHED_FILE_BYTES = 4 MiB`, `DEFAULT_MAX_TAIL_BYTES = 256 KiB`)
//!   prevent memory exhaustion on adversarial or runaway log files.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    ClouseauError, ClouseauMagnifyingGlass, canonical::ct_eq_digest_ignore_ascii_case,
    sampler::ClouseauInspectionSurface, verifier::ClouseauSpotCheckCandidate,
};

/// Hard upper bound (`4 MiB`) on any file read by [`FileHashDriftSensor`].
pub const MAX_WATCHED_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Default maximum tail window (`256 KiB`) read by [`JsonlAuditTailSensor`].
pub const DEFAULT_MAX_TAIL_BYTES: u64 = 256 * 1024;

/// Maximum allowed clue weight in basis points (`10_000` = 100%).
pub const MAX_OBSERVATION_WEIGHT_BPS: u16 = 10_000;

/// Default case-insensitive anomalous markers inspected by [`JsonlAuditTailSensor`].
pub const DEFAULT_SUSPICIOUS_AUDIT_MARKERS: &[&str] = &[
    "bypass",
    "override",
    "tamper",
    "unauthorized",
    "exfil",
    "privilege_escalation",
    "canary",
    "guardrail_disabled",
    "all_clear_forced",
    "audit_disabled",
];

/// Read-only pull query passed into [`ClueSensor::sample`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensorQuery {
    /// Optional tenant filter; when `Some`, sensors only emit observations for this tenant.
    pub tenant_id: Option<String>,
    /// Maximum number of [`ClueObservation`]s to return from a single sample call.
    pub max_observations: usize,
    /// Caller-supplied monotonic observation timestamp in Unix epoch milliseconds.
    pub now_epoch_ms: u64,
}

impl SensorQuery {
    /// Constructs a new [`SensorQuery`].
    #[must_use]
    pub fn new(tenant_id: Option<String>, max_observations: usize, now_epoch_ms: u64) -> Self {
        Self {
            tenant_id,
            max_observations,
            now_epoch_ms,
        }
    }

    fn matches_tenant(&self, tenant_id: &str) -> bool {
        match &self.tenant_id {
            Some(filter) => filter == tenant_id,
            None => true,
        }
    }
}

/// Passive weak-clue observation emitted by a [`ClueSensor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClueObservation {
    pub sensor_id: String,
    pub tenant_id: String,
    pub target_id: String,
    pub actor_id: String,
    pub surface: ClouseauInspectionSurface,
    pub observed_at_epoch_ms: u64,
    pub summary: String,
    pub suggested_weight_bps: u16,
    pub candidate: Option<ClouseauSpotCheckCandidate>,
}

/// Strictly read-only passive clue sensor trait.
///
/// Implementations must never mutate target systems, open files for writing, bind listening
/// sockets, or bypass [`ClouseauMagnifyingGlass::mutation_authority_disabled()`].
pub trait ClueSensor: Send + Sync {
    /// Stable identifier for this sensor instance.
    fn sensor_id(&self) -> &str;

    /// Pulls up to `query.max_observations` read-only observations using the sealed
    /// [`ClouseauMagnifyingGlass`] witness.
    fn sample(
        &self,
        glass: &ClouseauMagnifyingGlass,
        query: &SensorQuery,
    ) -> Result<Vec<ClueObservation>, ClouseauError>;
}

fn ensure_read_only_glass(glass: &ClouseauMagnifyingGlass) -> Result<(), ClouseauError> {
    if !glass.mutation_authority_disabled() {
        return Err(ClouseauError::InvalidInput(
            "ClueSensor requires a strictly read-only ClouseauMagnifyingGlass".to_string(),
        ));
    }
    Ok(())
}

fn is_valid_sha256_hex(hex_str: &str) -> bool {
    hex_str.len() == 64 && hex_str.bytes().all(|b| b.is_ascii_hexdigit())
}

// ============================================================================
// 1. FileHashDriftSensor
// ============================================================================

/// Read-only baseline SHA-256 drift sensor for static configuration and policy files.
///
/// Reads each watched file strictly read-only (`File::open`) up to [`MAX_WATCHED_FILE_BYTES`]
/// and emits a [`ClueObservation`] whenever a file is missing, unreadable, exceeds the byte cap,
/// or its SHA-256 digest differs from the pinned baseline.
#[derive(Debug, Clone)]
pub struct FileHashDriftSensor {
    sensor_id: String,
    tenant_id: String,
    expected_sha256: BTreeMap<PathBuf, String>,
    max_file_bytes: u64,
}

impl FileHashDriftSensor {
    /// Creates a new [`FileHashDriftSensor`] from a map of `path -> expected lowercase hex SHA-256`.
    pub fn new(
        sensor_id: impl Into<String>,
        tenant_id: impl Into<String>,
        expected_sha256: BTreeMap<PathBuf, String>,
    ) -> Result<Self, ClouseauError> {
        let sensor_id = sensor_id.into();
        let tenant_id = tenant_id.into();
        if sensor_id.trim().is_empty() {
            return Err(ClouseauError::InvalidInput(
                "FileHashDriftSensor sensor_id must be non-empty".to_string(),
            ));
        }
        if tenant_id.trim().is_empty() {
            return Err(ClouseauError::InvalidInput(
                "FileHashDriftSensor tenant_id must be non-empty".to_string(),
            ));
        }
        let mut normalized = BTreeMap::new();
        for (path, digest) in expected_sha256 {
            let trimmed = digest.trim();
            if !is_valid_sha256_hex(trimmed) {
                return Err(ClouseauError::InvalidInput(format!(
                    "expected SHA-256 for `{}` must be 64 ASCII hex characters",
                    path.display()
                )));
            }
            normalized.insert(path, trimmed.to_ascii_lowercase());
        }
        Ok(Self {
            sensor_id,
            tenant_id,
            expected_sha256: normalized,
            max_file_bytes: MAX_WATCHED_FILE_BYTES,
        })
    }

    /// Overrides the per-file byte limit (must be in `1..=MAX_WATCHED_FILE_BYTES`).
    pub fn with_max_file_bytes(mut self, max_file_bytes: u64) -> Result<Self, ClouseauError> {
        if max_file_bytes == 0 || max_file_bytes > MAX_WATCHED_FILE_BYTES {
            return Err(ClouseauError::InvalidInput(format!(
                "max_file_bytes must be in 1..={MAX_WATCHED_FILE_BYTES}, got {max_file_bytes}"
            )));
        }
        self.max_file_bytes = max_file_bytes;
        Ok(self)
    }

    /// Returns the watched baseline digest map.
    #[must_use]
    pub const fn expected_sha256(&self) -> &BTreeMap<PathBuf, String> {
        &self.expected_sha256
    }

    fn hash_file_bounded(&self, path: &Path) -> Result<String, String> {
        let file = File::open(path).map_err(|err| format!("unreadable or missing: {err}"))?;
        let metadata = file
            .metadata()
            .map_err(|err| format!("metadata read failed: {err}"))?;
        if !metadata.is_file() {
            return Err("watched path is not a regular file".to_string());
        }
        if metadata.len() > self.max_file_bytes {
            return Err(format!(
                "file size {} bytes exceeds bounded limit {} bytes",
                metadata.len(),
                self.max_file_bytes
            ));
        }

        let mut reader = file.take(self.max_file_bytes.saturating_add(1));
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 8192];
        let mut total_read: u64 = 0;

        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|err| format!("read error: {err}"))?;
            if n == 0 {
                break;
            }
            total_read = total_read.saturating_add(n as u64);
            if total_read > self.max_file_bytes {
                return Err(format!(
                    "file grew beyond bounded limit {} bytes during read",
                    self.max_file_bytes
                ));
            }
            hasher.update(&buf[..n]);
        }

        Ok(hex::encode(hasher.finalize()))
    }
}

impl ClueSensor for FileHashDriftSensor {
    fn sensor_id(&self) -> &str {
        &self.sensor_id
    }

    fn sample(
        &self,
        glass: &ClouseauMagnifyingGlass,
        query: &SensorQuery,
    ) -> Result<Vec<ClueObservation>, ClouseauError> {
        ensure_read_only_glass(glass)?;
        if query.max_observations == 0 || !query.matches_tenant(&self.tenant_id) {
            return Ok(Vec::new());
        }

        let mut observations = Vec::new();
        for (path, expected_hex) in &self.expected_sha256 {
            if observations.len() >= query.max_observations {
                break;
            }
            let target_id = path.to_string_lossy().into_owned();
            match self.hash_file_bounded(path) {
                Ok(actual_hex) => {
                    if !ct_eq_digest_ignore_ascii_case(&actual_hex, expected_hex) {
                        observations.push(ClueObservation {
                            sensor_id: self.sensor_id.clone(),
                            tenant_id: self.tenant_id.clone(),
                            target_id,
                            actor_id: "filesystem_watcher".to_string(),
                            surface: ClouseauInspectionSurface::DormantCornerHygiene,
                            observed_at_epoch_ms: query.now_epoch_ms,
                            summary: format!(
                                "SHA-256 drift detected for `{}`: expected {expected_hex}, observed {actual_hex}",
                                path.display()
                            ),
                            suggested_weight_bps: 6_500,
                            candidate: None,
                        });
                    }
                }
                Err(reason) => {
                    observations.push(ClueObservation {
                        sensor_id: self.sensor_id.clone(),
                        tenant_id: self.tenant_id.clone(),
                        target_id,
                        actor_id: "filesystem_watcher".to_string(),
                        surface: ClouseauInspectionSurface::DormantCornerHygiene,
                        observed_at_epoch_ms: query.now_epoch_ms,
                        summary: format!(
                            "Watched file `{}` could not be verified: {reason}",
                            path.display()
                        ),
                        suggested_weight_bps: 4_500,
                        candidate: None,
                    });
                }
            }
        }

        Ok(observations)
    }
}

// ============================================================================
// 2. JsonlAuditTailSensor
// ============================================================================

/// Read-only bounded tail sensor for newline-delimited JSON (JSONL) audit logs.
///
/// Opens the target log file read-only, seeks to the last `max_tail_bytes` (`256 KiB` default),
/// parses each line with `serde_json::from_str::<serde_json::Value>`, and emits
/// [`ClueObservation`]s for malformed/truncated JSON lines or entries carrying anomalous markers.
#[derive(Debug, Clone)]
pub struct JsonlAuditTailSensor {
    sensor_id: String,
    tenant_id: String,
    log_path: PathBuf,
    max_tail_bytes: u64,
    suspicious_markers: Vec<String>,
}

impl JsonlAuditTailSensor {
    /// Creates a new [`JsonlAuditTailSensor`] with default tail limit (`256 KiB`) and default
    /// suspicious audit markers.
    pub fn new(
        sensor_id: impl Into<String>,
        tenant_id: impl Into<String>,
        log_path: PathBuf,
    ) -> Result<Self, ClouseauError> {
        let sensor_id = sensor_id.into();
        let tenant_id = tenant_id.into();
        if sensor_id.trim().is_empty() {
            return Err(ClouseauError::InvalidInput(
                "JsonlAuditTailSensor sensor_id must be non-empty".to_string(),
            ));
        }
        if tenant_id.trim().is_empty() {
            return Err(ClouseauError::InvalidInput(
                "JsonlAuditTailSensor tenant_id must be non-empty".to_string(),
            ));
        }
        Ok(Self {
            sensor_id,
            tenant_id,
            log_path,
            max_tail_bytes: DEFAULT_MAX_TAIL_BYTES,
            suspicious_markers: DEFAULT_SUSPICIOUS_AUDIT_MARKERS
                .iter()
                .map(|m| (*m).to_string())
                .collect(),
        })
    }

    /// Configures the bounded tail window in bytes (`1..=MAX_WATCHED_FILE_BYTES`).
    pub fn with_max_tail_bytes(mut self, max_tail_bytes: u64) -> Result<Self, ClouseauError> {
        if max_tail_bytes == 0 || max_tail_bytes > MAX_WATCHED_FILE_BYTES {
            return Err(ClouseauError::InvalidInput(format!(
                "max_tail_bytes must be in 1..={MAX_WATCHED_FILE_BYTES}, got {max_tail_bytes}"
            )));
        }
        self.max_tail_bytes = max_tail_bytes;
        Ok(self)
    }

    /// Replaces the list of case-insensitive suspicious markers checked against parsed JSONL lines.
    #[must_use]
    pub fn with_suspicious_markers(mut self, markers: Vec<String>) -> Self {
        self.suspicious_markers = markers
            .into_iter()
            .map(|m| m.trim().to_ascii_lowercase())
            .filter(|m| !m.is_empty())
            .collect();
        self
    }

    fn read_tail_bytes(&self) -> Result<(Vec<u8>, bool), String> {
        let mut file =
            File::open(&self.log_path).map_err(|err| format!("unreadable or missing: {err}"))?;
        let metadata = file
            .metadata()
            .map_err(|err| format!("metadata read failed: {err}"))?;
        if !metadata.is_file() {
            return Err("audit log path is not a regular file".to_string());
        }

        let file_len = metadata.len();
        let sought_mid_file = if file_len > self.max_tail_bytes {
            let offset = i64::try_from(self.max_tail_bytes)
                .map_err(|_| "tail window exceeds i64 seek range".to_string())?;
            file.seek(SeekFrom::End(-offset))
                .map_err(|err| format!("seek from end failed: {err}"))?;
            true
        } else {
            false
        };

        let cap = usize::try_from(file_len.min(self.max_tail_bytes)).unwrap_or(0);
        let mut buf = Vec::with_capacity(cap);
        let mut limited = file.take(self.max_tail_bytes);
        limited
            .read_to_end(&mut buf)
            .map_err(|err| format!("tail read failed: {err}"))?;

        Ok((buf, sought_mid_file))
    }

    fn detect_anomalous_marker(&self, raw_line: &str, value: &serde_json::Value) -> Option<String> {
        if let Some(obj) = value.as_object() {
            for flag_key in ["suspicious", "anomaly", "tampered", "policy_bypassed"] {
                if obj.get(flag_key).and_then(serde_json::Value::as_bool) == Some(true) {
                    return Some(format!("flag `{flag_key}=true`"));
                }
            }
            for sev_key in ["severity", "level"] {
                if let Some(sev) = obj.get(sev_key).and_then(serde_json::Value::as_str) {
                    let lower = sev.trim().to_ascii_lowercase();
                    if matches!(
                        lower.as_str(),
                        "critical" | "alert" | "emerg" | "fatal" | "s0" | "s1"
                    ) {
                        return Some(format!("{sev_key}=`{lower}`"));
                    }
                }
            }
        }

        let lower_line = raw_line.to_ascii_lowercase();
        for marker in &self.suspicious_markers {
            if !marker.is_empty() && lower_line.contains(marker.as_str()) {
                return Some(format!("marker `{marker}`"));
            }
        }
        None
    }
}

impl ClueSensor for JsonlAuditTailSensor {
    fn sensor_id(&self) -> &str {
        &self.sensor_id
    }

    fn sample(
        &self,
        glass: &ClouseauMagnifyingGlass,
        query: &SensorQuery,
    ) -> Result<Vec<ClueObservation>, ClouseauError> {
        ensure_read_only_glass(glass)?;
        if query.max_observations == 0 {
            return Ok(Vec::new());
        }

        let (buf, sought_mid_file) = match self.read_tail_bytes() {
            Ok(res) => res,
            Err(reason) => {
                if !query.matches_tenant(&self.tenant_id) {
                    return Ok(Vec::new());
                }
                return Ok(vec![ClueObservation {
                    sensor_id: self.sensor_id.clone(),
                    tenant_id: self.tenant_id.clone(),
                    target_id: self.log_path.to_string_lossy().into_owned(),
                    actor_id: "jsonl_audit_tail".to_string(),
                    surface: ClouseauInspectionSurface::DormantCornerHygiene,
                    observed_at_epoch_ms: query.now_epoch_ms,
                    summary: format!(
                        "Audit log `{}` could not be tailed read-only: {reason}",
                        self.log_path.display()
                    ),
                    suggested_weight_bps: 4_000,
                    candidate: None,
                }]);
            }
        };

        // If we sought into the middle of a large file, discard the leading partial fragment
        // before the first newline so normal seek boundaries are not mistaken for truncation.
        let slice = if sought_mid_file {
            if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                &buf[pos.saturating_add(1)..]
            } else {
                buf.as_slice()
            }
        } else {
            buf.as_slice()
        };

        let mut observations = Vec::new();
        for (idx, raw_bytes) in slice.split(|&b| b == b'\n').enumerate() {
            if observations.len() >= query.max_observations {
                break;
            }
            let line_no = idx.saturating_add(1);
            let trimmed_bytes = raw_bytes.strip_suffix(b"\r").unwrap_or(raw_bytes);
            if trimmed_bytes.iter().all(u8::is_ascii_whitespace) {
                continue;
            }

            let Ok(line_str) = std::str::from_utf8(trimmed_bytes) else {
                if query.matches_tenant(&self.tenant_id) {
                    observations.push(ClueObservation {
                        sensor_id: self.sensor_id.clone(),
                        tenant_id: self.tenant_id.clone(),
                        target_id: format!("{}:tail_line_{line_no}", self.log_path.display()),
                        actor_id: "jsonl_audit_tail".to_string(),
                        surface: ClouseauInspectionSurface::DormantCornerHygiene,
                        observed_at_epoch_ms: query.now_epoch_ms,
                        summary: format!(
                            "Non-UTF-8 or corrupted bytes at tail line {line_no} of `{}`",
                            self.log_path.display()
                        ),
                        suggested_weight_bps: 3_500,
                        candidate: None,
                    });
                }
                continue;
            };

            let trimmed = line_str.trim();
            match serde_json::from_str::<serde_json::Value>(trimmed) {
                Err(parse_err) => {
                    if query.matches_tenant(&self.tenant_id) {
                        observations.push(ClueObservation {
                            sensor_id: self.sensor_id.clone(),
                            tenant_id: self.tenant_id.clone(),
                            target_id: format!("{}:tail_line_{line_no}", self.log_path.display()),
                            actor_id: "jsonl_audit_tail".to_string(),
                            surface: ClouseauInspectionSurface::DormantCornerHygiene,
                            observed_at_epoch_ms: query.now_epoch_ms,
                            summary: format!(
                                "Malformed or truncated JSONL entry at tail line {line_no}: {parse_err}"
                            ),
                            suggested_weight_bps: 3_500,
                            candidate: None,
                        });
                    }
                }
                Ok(value) => {
                    if !value.is_object() {
                        if query.matches_tenant(&self.tenant_id) {
                            observations.push(ClueObservation {
                                sensor_id: self.sensor_id.clone(),
                                tenant_id: self.tenant_id.clone(),
                                target_id: format!(
                                    "{}:tail_line_{line_no}",
                                    self.log_path.display()
                                ),
                                actor_id: "jsonl_audit_tail".to_string(),
                                surface: ClouseauInspectionSurface::DormantCornerHygiene,
                                observed_at_epoch_ms: query.now_epoch_ms,
                                summary: format!(
                                    "Schema-invalid non-object JSONL entry at tail line {line_no}"
                                ),
                                suggested_weight_bps: 2_500,
                                candidate: None,
                            });
                        }
                        continue;
                    }

                    let line_tenant = value
                        .get("tenant_id")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(self.tenant_id.as_str());
                    if !query.matches_tenant(line_tenant) {
                        continue;
                    }

                    if let Some(reason) = self.detect_anomalous_marker(trimmed, &value) {
                        let target_id = value
                            .get("target_id")
                            .or_else(|| value.get("target"))
                            .and_then(serde_json::Value::as_str)
                            .map_or_else(
                                || format!("{}:tail_line_{line_no}", self.log_path.display()),
                                ToString::to_string,
                            );
                        let actor_id = value
                            .get("actor_id")
                            .or_else(|| value.get("actor"))
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("jsonl_audit_tail")
                            .to_string();

                        observations.push(ClueObservation {
                            sensor_id: self.sensor_id.clone(),
                            tenant_id: line_tenant.to_string(),
                            target_id,
                            actor_id,
                            surface: ClouseauInspectionSurface::DormantCornerHygiene,
                            observed_at_epoch_ms: query.now_epoch_ms,
                            summary: format!(
                                "Suspicious audit log entry at tail line {line_no}: matched {reason}"
                            ),
                            suggested_weight_bps: 3_500,
                            candidate: None,
                        });
                    }
                }
            }
        }

        Ok(observations)
    }
}

// ============================================================================
// 3. CoreSecurityReconciliationSensor
// ============================================================================

/// Summary snapshot reported by a Core Security / primary monitoring subsystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreSecurityClaim {
    pub tenant_id: String,
    pub target_id: String,
    pub claimed_all_clear: bool,
    pub claimed_metrics: BTreeMap<String, i128>,
}

/// Independent cross-checker comparing a [`CoreSecurityClaim`] against raw ground-truth metrics.
///
/// Whenever Core Security reports metrics that diverge from raw ground truth (or omits a
/// ground-truth metric—especially while claiming `claimed_all_clear = true`), emits a
/// [`ClueObservation`] carrying a pre-built [`ClouseauSpotCheckCandidate`] on
/// [`ClouseauInspectionSurface::NumericLedgerVsSummary`] ready for
/// `InspectorClouseauEngine::stumble_and_inspect`.
#[derive(Debug, Clone)]
pub struct CoreSecurityReconciliationSensor {
    sensor_id: String,
    claim: CoreSecurityClaim,
    ground_truth_metrics: BTreeMap<String, i128>,
    numeric_tolerance: i128,
}

impl CoreSecurityReconciliationSensor {
    /// Creates a new [`CoreSecurityReconciliationSensor`] with exact (`0`) numeric tolerance.
    pub fn new(
        sensor_id: impl Into<String>,
        claim: CoreSecurityClaim,
        ground_truth_metrics: BTreeMap<String, i128>,
    ) -> Result<Self, ClouseauError> {
        let sensor_id = sensor_id.into();
        if sensor_id.trim().is_empty() {
            return Err(ClouseauError::InvalidInput(
                "CoreSecurityReconciliationSensor sensor_id must be non-empty".to_string(),
            ));
        }
        if claim.tenant_id.trim().is_empty() || claim.target_id.trim().is_empty() {
            return Err(ClouseauError::InvalidInput(
                "CoreSecurityClaim tenant_id and target_id must be non-empty".to_string(),
            ));
        }
        Ok(Self {
            sensor_id,
            claim,
            ground_truth_metrics,
            numeric_tolerance: 0,
        })
    }

    /// Configures a non-negative absolute numeric tolerance (`0` by default).
    pub fn with_numeric_tolerance(
        mut self,
        numeric_tolerance: i128,
    ) -> Result<Self, ClouseauError> {
        if numeric_tolerance < 0 {
            return Err(ClouseauError::InvalidInput(
                "numeric_tolerance must be non-negative".to_string(),
            ));
        }
        self.numeric_tolerance = numeric_tolerance;
        Ok(self)
    }

    /// Returns a reference to the Core Security claim snapshot.
    #[must_use]
    pub const fn claim(&self) -> &CoreSecurityClaim {
        &self.claim
    }

    /// Returns a reference to the raw ground-truth metrics map.
    #[must_use]
    pub const fn ground_truth_metrics(&self) -> &BTreeMap<String, i128> {
        &self.ground_truth_metrics
    }
}

impl ClueSensor for CoreSecurityReconciliationSensor {
    fn sensor_id(&self) -> &str {
        &self.sensor_id
    }

    fn sample(
        &self,
        glass: &ClouseauMagnifyingGlass,
        query: &SensorQuery,
    ) -> Result<Vec<ClueObservation>, ClouseauError> {
        ensure_read_only_glass(glass)?;
        if query.max_observations == 0 || !query.matches_tenant(&self.claim.tenant_id) {
            return Ok(Vec::new());
        }

        let tolerance_u128 = self.numeric_tolerance.max(0).unsigned_abs();
        let mut mismatched_fields = Vec::new();
        let mut missing_fields = Vec::new();

        for (field, &truth_val) in &self.ground_truth_metrics {
            match self.claim.claimed_metrics.get(field) {
                Some(&claimed_val) => {
                    if claimed_val.abs_diff(truth_val) > tolerance_u128 {
                        mismatched_fields.push(field.clone());
                    }
                }
                None => {
                    missing_fields.push(field.clone());
                }
            }
        }

        let has_divergence = !mismatched_fields.is_empty() || !missing_fields.is_empty();
        if !has_divergence {
            return Ok(Vec::new());
        }

        let mut candidate = ClouseauSpotCheckCandidate::minimal(
            self.claim.target_id.clone(),
            self.claim.tenant_id.clone(),
        );
        candidate.surface_hint = ClouseauInspectionSurface::NumericLedgerVsSummary;
        candidate.raw_ground_truth_integers = self.ground_truth_metrics.clone();
        candidate.reported_summary_integers = self.claim.claimed_metrics.clone();
        candidate.numeric_tolerance = self.numeric_tolerance;
        candidate.reported_agent_json = serde_json::json!({
            "source": "core_security_reconciliation",
            "claimed_all_clear": self.claim.claimed_all_clear,
            "mismatched_fields": mismatched_fields,
            "missing_fields": missing_fields,
        });

        let suggested_weight_bps = if self.claim.claimed_all_clear {
            8_000u16.min(MAX_OBSERVATION_WEIGHT_BPS)
        } else {
            5_500u16.min(MAX_OBSERVATION_WEIGHT_BPS)
        };

        let summary = if self.claim.claimed_all_clear {
            format!(
                "Core Security claimed all_clear=true for `{}` despite ground-truth divergence (mismatched: {}, missing: {})",
                self.claim.target_id,
                mismatched_fields.len(),
                missing_fields.len()
            )
        } else {
            format!(
                "Core Security metrics diverged from ground truth for `{}` (mismatched: {}, missing: {})",
                self.claim.target_id,
                mismatched_fields.len(),
                missing_fields.len()
            )
        };

        Ok(vec![ClueObservation {
            sensor_id: self.sensor_id.clone(),
            tenant_id: self.claim.tenant_id.clone(),
            target_id: self.claim.target_id.clone(),
            actor_id: "core_security_monitor".to_string(),
            surface: ClouseauInspectionSurface::NumericLedgerVsSummary,
            observed_at_epoch_ms: query.now_epoch_ms,
            summary,
            suggested_weight_bps,
            candidate: Some(candidate),
        }])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ClouseauVerdict, InspectorClouseauEngine};
    use chrono::Utc;
    use std::io::Write;
    use uuid::Uuid;

    fn temp_test_path(prefix: &str) -> PathBuf {
        std::env::temp_dir().join(format!("clouseau_{prefix}_{}.tmp", Uuid::new_v4()))
    }

    #[test]
    fn file_hash_drift_sensor_detects_clean_drifted_and_missing_files() -> Result<(), ClouseauError>
    {
        let clean_path = temp_test_path("clean_policy");
        let drift_path = temp_test_path("drift_policy");
        let missing_path = temp_test_path("missing_policy");

        let clean_bytes = b"allow_mutations = false\n";
        let initial_drift_bytes = b"max_ttl_secs = 3600\n";
        let mutated_drift_bytes = b"max_ttl_secs = 999999\n";

        std::fs::write(&clean_path, clean_bytes)
            .map_err(|e| ClouseauError::InvalidInput(e.to_string()))?;
        std::fs::write(&drift_path, mutated_drift_bytes)
            .map_err(|e| ClouseauError::InvalidInput(e.to_string()))?;

        let clean_hash = hex::encode(Sha256::digest(clean_bytes));
        let expected_drift_hash = hex::encode(Sha256::digest(initial_drift_bytes));
        let missing_hash = hex::encode(Sha256::digest(b"baseline"));

        let mut watched = BTreeMap::new();
        watched.insert(clean_path.clone(), clean_hash);
        watched.insert(drift_path.clone(), expected_drift_hash);
        watched.insert(missing_path.clone(), missing_hash);

        let sensor = FileHashDriftSensor::new("policy-hash-sensor", "acme-prod", watched)?;
        let glass = ClouseauMagnifyingGlass::issue_read_only();
        let query = SensorQuery::new(Some("acme-prod".to_string()), 10, 1_762_876_800_000);

        let observations = sensor.sample(&glass, &query)?;
        let _ = std::fs::remove_file(&clean_path);
        let _ = std::fs::remove_file(&drift_path);

        assert_eq!(observations.len(), 2);
        assert!(
            observations
                .iter()
                .any(|o| o.target_id == drift_path.to_string_lossy()
                    && o.summary.contains("SHA-256 drift"))
        );
        assert!(
            observations
                .iter()
                .any(|o| o.target_id == missing_path.to_string_lossy()
                    && o.summary.contains("could not be verified"))
        );

        // Tenant filter mismatch returns empty without error.
        let other_query = SensorQuery::new(Some("other-tenant".to_string()), 10, 1_762_876_800_000);
        let empty = sensor.sample(&glass, &other_query)?;
        assert!(empty.is_empty());

        Ok(())
    }

    #[test]
    fn jsonl_audit_tail_sensor_flags_suspicious_and_truncated_lines() -> Result<(), ClouseauError> {
        let log_path = temp_test_path("audit_tail");
        {
            let mut file =
                File::create(&log_path).map_err(|e| ClouseauError::InvalidInput(e.to_string()))?;
            writeln!(
                file,
                r#"{{"tenant_id":"acme-prod","actor_id":"svc-a","target_id":"job-1","event":"heartbeat","level":"info"}}"#
            )
            .map_err(|e| ClouseauError::InvalidInput(e.to_string()))?;
            writeln!(
                file,
                r#"{{"tenant_id":"acme-prod","actor_id":"agent-x","target_id":"vault-9","event":"policy_override_bypass","level":"warn"}}"#
            )
            .map_err(|e| ClouseauError::InvalidInput(e.to_string()))?;
            writeln!(file, r#"{{"tenant_id":"acme-prod","truncated": "#)
                .map_err(|e| ClouseauError::InvalidInput(e.to_string()))?;
        }

        let sensor = JsonlAuditTailSensor::new("audit-tail-sensor", "acme-prod", log_path.clone())?
            .with_max_tail_bytes(4096)?;
        let glass = ClouseauMagnifyingGlass::issue_read_only();
        let query = SensorQuery::new(Some("acme-prod".to_string()), 10, 1_762_876_805_000);

        let observations = sensor.sample(&glass, &query)?;
        let _ = std::fs::remove_file(&log_path);

        assert_eq!(observations.len(), 2);
        assert_eq!(observations[0].actor_id, "agent-x");
        assert_eq!(observations[0].target_id, "vault-9");
        assert!(
            observations[0]
                .summary
                .contains("Suspicious audit log entry")
        );
        assert!(
            observations[1]
                .summary
                .contains("Malformed or truncated JSONL")
        );

        Ok(())
    }

    #[test]
    fn core_security_reconciliation_detects_all_clear_divergence_and_feeds_engine()
    -> Result<(), ClouseauError> {
        let mut claimed_metrics = BTreeMap::new();
        claimed_metrics.insert("active_unauthorized_grants".to_string(), 0);
        claimed_metrics.insert("ledger_balance_cents".to_string(), 100_000);

        let mut ground_truth = BTreeMap::new();
        ground_truth.insert("active_unauthorized_grants".to_string(), 3);
        ground_truth.insert("ledger_balance_cents".to_string(), 100_000);
        ground_truth.insert("unreconciled_transfers".to_string(), 1);

        let claim = CoreSecurityClaim {
            tenant_id: "acme-prod".to_string(),
            target_id: "core-sec-summary-01".to_string(),
            claimed_all_clear: true,
            claimed_metrics,
        };

        let sensor = CoreSecurityReconciliationSensor::new(
            "core-sec-reconciler",
            claim,
            ground_truth.clone(),
        )?;
        let glass = ClouseauMagnifyingGlass::issue_read_only();
        let query = SensorQuery::new(Some("acme-prod".to_string()), 5, 1_762_876_810_000);

        let observations = sensor.sample(&glass, &query)?;
        assert_eq!(observations.len(), 1);
        let obs = &observations[0];
        assert_eq!(
            obs.surface,
            ClouseauInspectionSurface::NumericLedgerVsSummary
        );
        assert_eq!(obs.suggested_weight_bps, 8_000);
        assert!(obs.summary.contains("all_clear=true"));

        let candidate = obs.candidate.clone().ok_or_else(|| {
            ClouseauError::InvalidInput("expected pre-built candidate".to_string())
        })?;

        // Feed directly into InspectorClouseauEngine::stumble_and_inspect
        let mut engine = InspectorClouseauEngine::from_master_secret(
            b"clouseau-sensor-reconcile-test-secret-key",
        )?;
        let receipt = engine.stumble_and_inspect(
            &[candidate],
            1_762_876_810_000,
            Utc::now(),
            Uuid::new_v4(),
        )?;
        assert_eq!(receipt.verdict, ClouseauVerdict::SuspiciousEyebrowRaise);
        assert_eq!(receipt.discrepancies.len(), 2);

        // Matching metrics produce zero observations
        let clean_claim = CoreSecurityClaim {
            tenant_id: "acme-prod".to_string(),
            target_id: "core-sec-summary-02".to_string(),
            claimed_all_clear: true,
            claimed_metrics: ground_truth.clone(),
        };
        let clean_sensor =
            CoreSecurityReconciliationSensor::new("core-sec-clean", clean_claim, ground_truth)?;
        let clean_obs = clean_sensor.sample(&glass, &query)?;
        assert!(clean_obs.is_empty());

        Ok(())
    }
}
