//! Zero-ML, deterministic, panic-free statistical outlier & anomaly detectors.
//!
//! Catches subtle *"this doesn't seem right"* anomalies using pure integer arithmetic
//! (Median + MAD, cardinality burst ratios, and UTC quiet-hour activity bounds):
//! - Zero floating-point nondeterminism.
//! - Zero ML model dependencies.
//! - Safe against `i128::MIN` / `i128::MAX` overflow via `abs_diff` and `u128` scaling.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

use crate::ClouseauError;

/// Minimum required baseline sample count for [`NumericOutlierDetector`].
pub const MIN_NUMERIC_OUTLIER_SAMPLES: usize = 5;

/// Default MAD multiplier in basis points (`35_000` = `3.5x` MAD).
pub const DEFAULT_MAD_MULTIPLIER_BPS: u64 = 35_000;

/// Default cardinality burst multiplier in basis points (`25_000` = `2.5x` median).
pub const DEFAULT_CARDINALITY_BURST_MULTIPLIER_BPS: u64 = 25_000;

/// Classification of deterministic statistical outlier findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutlierKind {
    /// Observed integer value exceeded rolling `median +/- (mad * mad_multiplier_bps / 10_000)`.
    NumericMadSpike,
    /// Observed unique entity count exceeded rolling `median * burst_multiplier_bps / 10_000`.
    CardinalityBurst,
    /// Observed activity count during configured UTC quiet hours exceeded `max_quiet_events`.
    QuietHourActivity,
}

/// Explainable, deterministic finding emitted by an outlier detector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutlierFinding {
    pub kind: OutlierKind,
    pub tenant_id: String,
    pub target_id: String,
    pub observed_value: i128,
    pub baseline_median: i128,
    pub baseline_mad: u128,
    pub deviation_bps: u64,
    pub suggested_weight_bps: u16,
    pub explanation: String,
}

/// Computes the exact lower-midpoint median of a non-empty `i128` slice without overflow,
/// even when values span `i128::MIN..=i128::MAX`.
fn median_i128(samples: &[i128]) -> Option<i128> {
    if samples.is_empty() {
        return None;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let n = sorted.len();
    if n.is_multiple_of(2) {
        let lo = sorted[n / 2 - 1];
        let hi = sorted[n / 2];
        let half_diff = hi.abs_diff(lo) / 2;
        Some(lo.wrapping_add_unsigned(half_diff))
    } else {
        Some(sorted[n / 2])
    }
}

/// Computes the exact lower-midpoint median of a non-empty `u128` slice without overflow.
fn median_u128(samples: &[u128]) -> Option<u128> {
    if samples.is_empty() {
        return None;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let n = sorted.len();
    if n.is_multiple_of(2) {
        let lo = sorted[n / 2 - 1];
        let hi = sorted[n / 2];
        Some(lo + (hi - lo) / 2)
    } else {
        Some(sorted[n / 2])
    }
}

/// Computes `floor(value * multiplier_bps / 10_000)` in `u128` without intermediate overflow.
fn scale_bps_u128(value: u128, multiplier_bps: u64) -> u128 {
    let mult = u128::from(multiplier_bps);
    let q = value / 10_000;
    let r = value % 10_000;
    q.saturating_mul(mult)
        .saturating_add(r.saturating_mul(mult) / 10_000)
}

/// Computes `floor(numerator * 10_000 / denominator)` clamped to `u64::MAX`, without overflow.
fn ratio_bps_u128(numerator: u128, denominator: u128) -> u64 {
    if denominator == 0 {
        return if numerator == 0 { 0 } else { u64::MAX };
    }
    let whole = numerator / denominator;
    let rem = numerator % denominator;
    let frac = if let Some(scaled) = rem.checked_mul(10_000) {
        scaled / denominator
    } else {
        rem / (denominator / 10_000).max(1)
    };
    let total = whole.saturating_mul(10_000).saturating_add(frac);
    u64::try_from(total).unwrap_or(u64::MAX)
}

/// Maps a `deviation_bps` magnitude into a bounded weak-clue weight (`1_500..=6_500` bps).
fn weight_from_deviation_bps(deviation_bps: u64, base_bps: u16) -> u16 {
    let bonus = u16::try_from((deviation_bps / 10_000).saturating_mul(500)).unwrap_or(4_000);
    base_bps.saturating_add(bonus).clamp(1_500, 6_500)
}

// ============================================================================
// 1. NumericOutlierDetector (Pure-Integer Median + MAD)
// ============================================================================

/// Bounded rolling-window integer Median + MAD (Median Absolute Deviation) outlier detector.
///
/// Uses pure integer `abs_diff` / `u128` arithmetic so extreme values (`i128::MIN`, `i128::MAX`)
/// never panic or overflow. When the rolling baseline is constant (`MAD == 0`), falls back to
/// `min_abs_delta`.
#[derive(Debug, Clone)]
pub struct NumericOutlierDetector {
    window: VecDeque<i128>,
    max_window: usize,
    min_samples: usize,
    mad_multiplier_bps: u64,
    min_abs_delta: u128,
}

impl NumericOutlierDetector {
    /// Creates a new [`NumericOutlierDetector`].
    ///
    /// Rejects `min_samples < 5`, `max_window < min_samples`, or `mad_multiplier_bps == 0`.
    pub fn new(
        max_window: usize,
        min_samples: usize,
        mad_multiplier_bps: u64,
        min_abs_delta: u128,
    ) -> Result<Self, ClouseauError> {
        if min_samples < MIN_NUMERIC_OUTLIER_SAMPLES {
            return Err(ClouseauError::InvalidInput(format!(
                "NumericOutlierDetector min_samples must be >= {MIN_NUMERIC_OUTLIER_SAMPLES}, got {min_samples}"
            )));
        }
        if max_window < min_samples {
            return Err(ClouseauError::InvalidInput(format!(
                "NumericOutlierDetector max_window ({max_window}) must be >= min_samples ({min_samples})"
            )));
        }
        if mad_multiplier_bps == 0 {
            return Err(ClouseauError::InvalidInput(
                "NumericOutlierDetector mad_multiplier_bps must be > 0".to_string(),
            ));
        }
        Ok(Self {
            window: VecDeque::with_capacity(max_window.min(1024)),
            max_window,
            min_samples,
            mad_multiplier_bps,
            min_abs_delta,
        })
    }

    /// Returns the number of samples currently retained in the rolling baseline window.
    #[must_use]
    pub fn window_len(&self) -> usize {
        self.window.len()
    }

    /// Computes `(median, mad)` over the current rolling window, if at least `min_samples` are present.
    #[must_use]
    pub fn baseline_stats(&self) -> Option<(i128, u128)> {
        if self.window.len() < self.min_samples {
            return None;
        }
        let samples: Vec<i128> = self.window.iter().copied().collect();
        let median = median_i128(&samples)?;
        let deviations: Vec<u128> = samples.iter().map(|&v| v.abs_diff(median)).collect();
        let mad = median_u128(&deviations)?;
        Some((median, mad))
    }

    /// Evaluates `value` against the current rolling baseline without mutating the window.
    #[must_use]
    pub fn evaluate(
        &self,
        tenant_id: &str,
        target_id: &str,
        value: i128,
    ) -> Option<OutlierFinding> {
        let (median, mad) = self.baseline_stats()?;
        let abs_delta = value.abs_diff(median);

        let (is_outlier, deviation_bps, explanation) = if mad == 0 {
            let floor = self.min_abs_delta.max(1);
            if abs_delta >= floor {
                let dev_bps = ratio_bps_u128(abs_delta, floor);
                (
                    true,
                    dev_bps,
                    format!(
                        "Value {value} deviated by {abs_delta} from constant baseline median {median} (MAD=0, min_abs_delta={floor})"
                    ),
                )
            } else {
                (false, 0, String::new())
            }
        } else {
            let threshold = scale_bps_u128(mad, self.mad_multiplier_bps);
            if abs_delta > threshold {
                let dev_bps = ratio_bps_u128(abs_delta, mad);
                (
                    true,
                    dev_bps,
                    format!(
                        "Value {value} deviated by {abs_delta} from baseline median {median} (MAD={mad}, threshold={threshold}, multiplier_bps={})",
                        self.mad_multiplier_bps
                    ),
                )
            } else {
                (false, 0, String::new())
            }
        };

        if !is_outlier {
            return None;
        }

        Some(OutlierFinding {
            kind: OutlierKind::NumericMadSpike,
            tenant_id: tenant_id.to_string(),
            target_id: target_id.to_string(),
            observed_value: value,
            baseline_median: median,
            baseline_mad: mad,
            deviation_bps,
            suggested_weight_bps: weight_from_deviation_bps(deviation_bps, 2_500),
            explanation,
        })
    }

    /// Evaluates `value` against the current baseline and then appends it to the bounded rolling
    /// window (evicting the oldest sample when at `max_window`).
    pub fn observe(
        &mut self,
        tenant_id: &str,
        target_id: &str,
        value: i128,
    ) -> Option<OutlierFinding> {
        let finding = self.evaluate(tenant_id, target_id, value);
        if self.window.len() >= self.max_window {
            let _ = self.window.pop_front();
        }
        self.window.push_back(value);
        finding
    }
}

impl Default for NumericOutlierDetector {
    fn default() -> Self {
        Self {
            window: VecDeque::with_capacity(64),
            max_window: 64,
            min_samples: MIN_NUMERIC_OUTLIER_SAMPLES,
            mad_multiplier_bps: DEFAULT_MAD_MULTIPLIER_BPS,
            min_abs_delta: 1,
        }
    }
}

// ============================================================================
// 2. CardinalityBurstDetector
// ============================================================================

/// Rolling bounded-window unique entity cardinality burst detector.
///
/// Flags an epoch's unique entity count (`u64`) when it meets `min_absolute_floor` and exceeds
/// `median * burst_multiplier_bps / 10_000`.
#[derive(Debug, Clone)]
pub struct CardinalityBurstDetector {
    window: VecDeque<u64>,
    max_window: usize,
    min_samples: usize,
    burst_multiplier_bps: u64,
    min_absolute_floor: u64,
}

impl CardinalityBurstDetector {
    /// Creates a new [`CardinalityBurstDetector`].
    ///
    /// Rejects `min_samples == 0`, `max_window < min_samples`, or `burst_multiplier_bps <= 10_000`.
    pub fn new(
        max_window: usize,
        min_samples: usize,
        burst_multiplier_bps: u64,
        min_absolute_floor: u64,
    ) -> Result<Self, ClouseauError> {
        if min_samples == 0 {
            return Err(ClouseauError::InvalidInput(
                "CardinalityBurstDetector min_samples must be > 0".to_string(),
            ));
        }
        if max_window < min_samples {
            return Err(ClouseauError::InvalidInput(format!(
                "CardinalityBurstDetector max_window ({max_window}) must be >= min_samples ({min_samples})"
            )));
        }
        if burst_multiplier_bps <= 10_000 {
            return Err(ClouseauError::InvalidInput(format!(
                "CardinalityBurstDetector burst_multiplier_bps must be > 10_000, got {burst_multiplier_bps}"
            )));
        }
        Ok(Self {
            window: VecDeque::with_capacity(max_window.min(1024)),
            max_window,
            min_samples,
            burst_multiplier_bps,
            min_absolute_floor,
        })
    }

    /// Returns the number of historical epoch counts currently retained.
    #[must_use]
    pub fn window_len(&self) -> usize {
        self.window.len()
    }

    /// Evaluates `unique_count` against the current rolling window without mutating state.
    #[must_use]
    pub fn evaluate(
        &self,
        tenant_id: &str,
        target_id: &str,
        unique_count: u64,
    ) -> Option<OutlierFinding> {
        if self.window.len() < self.min_samples || unique_count < self.min_absolute_floor {
            return None;
        }
        let samples_u128: Vec<u128> = self.window.iter().map(|&c| u128::from(c)).collect();
        let median = median_u128(&samples_u128)?;
        let deviations: Vec<u128> = samples_u128.iter().map(|&c| c.abs_diff(median)).collect();
        let mad = median_u128(&deviations).unwrap_or(0);

        let threshold = scale_bps_u128(median, self.burst_multiplier_bps);
        let observed_u128 = u128::from(unique_count);
        if observed_u128 <= threshold {
            return None;
        }

        let deviation_bps = ratio_bps_u128(observed_u128, median.max(1));
        let baseline_median_i128 = i128::try_from(median).unwrap_or(i128::MAX);

        Some(OutlierFinding {
            kind: OutlierKind::CardinalityBurst,
            tenant_id: tenant_id.to_string(),
            target_id: target_id.to_string(),
            observed_value: i128::from(unique_count),
            baseline_median: baseline_median_i128,
            baseline_mad: mad,
            deviation_bps,
            suggested_weight_bps: weight_from_deviation_bps(deviation_bps, 2_500),
            explanation: format!(
                "Unique cardinality {unique_count} exceeded burst threshold {threshold} (baseline median={median}, multiplier_bps={}, floor={})",
                self.burst_multiplier_bps, self.min_absolute_floor
            ),
        })
    }

    /// Evaluates `unique_count` against the rolling window and then appends it to the window.
    pub fn observe(
        &mut self,
        tenant_id: &str,
        target_id: &str,
        unique_count: u64,
    ) -> Option<OutlierFinding> {
        let finding = self.evaluate(tenant_id, target_id, unique_count);
        if self.window.len() >= self.max_window {
            let _ = self.window.pop_front();
        }
        self.window.push_back(unique_count);
        finding
    }
}

impl Default for CardinalityBurstDetector {
    fn default() -> Self {
        Self {
            window: VecDeque::with_capacity(32),
            max_window: 32,
            min_samples: 5,
            burst_multiplier_bps: DEFAULT_CARDINALITY_BURST_MULTIPLIER_BPS,
            min_absolute_floor: 10,
        }
    }
}

// ============================================================================
// 3. QuietHourActivityDetector
// ============================================================================

/// Deterministic UTC quiet-hour activity burst detector (supports midnight wrap-around ranges
/// such as `23..=4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuietHourActivityDetector {
    start_hour_utc: u8,
    end_hour_utc: u8,
    max_quiet_events: u64,
}

impl QuietHourActivityDetector {
    /// Creates a new [`QuietHourActivityDetector`] for the inclusive UTC hour range
    /// `start_hour_utc..=end_hour_utc` (wrapping across midnight when `start_hour_utc > end_hour_utc`).
    pub fn new(
        start_hour_utc: u8,
        end_hour_utc: u8,
        max_quiet_events: u64,
    ) -> Result<Self, ClouseauError> {
        if start_hour_utc > 23 || end_hour_utc > 23 {
            return Err(ClouseauError::InvalidInput(format!(
                "QuietHourActivityDetector hours must be in 0..=23, got {start_hour_utc}..={end_hour_utc}"
            )));
        }
        Ok(Self {
            start_hour_utc,
            end_hour_utc,
            max_quiet_events,
        })
    }

    /// Returns `true` if `hour_utc` (`0..=23`) falls inside the configured quiet-hour window.
    #[must_use]
    pub const fn is_quiet_hour(&self, hour_utc: u8) -> bool {
        if hour_utc > 23 {
            return false;
        }
        if self.start_hour_utc <= self.end_hour_utc {
            hour_utc >= self.start_hour_utc && hour_utc <= self.end_hour_utc
        } else {
            hour_utc >= self.start_hour_utc || hour_utc <= self.end_hour_utc
        }
    }

    /// Evaluates an event count observed at an explicit UTC hour (`0..=23`).
    pub fn observe_hour_utc(
        &self,
        tenant_id: &str,
        target_id: &str,
        hour_utc: u8,
        event_count: u64,
    ) -> Result<Option<OutlierFinding>, ClouseauError> {
        if hour_utc > 23 {
            return Err(ClouseauError::InvalidInput(format!(
                "hour_utc must be in 0..=23, got {hour_utc}"
            )));
        }
        if !self.is_quiet_hour(hour_utc) || event_count <= self.max_quiet_events {
            return Ok(None);
        }

        let deviation_bps = ratio_bps_u128(
            u128::from(event_count),
            u128::from(self.max_quiet_events.max(1)),
        );

        Ok(Some(OutlierFinding {
            kind: OutlierKind::QuietHourActivity,
            tenant_id: tenant_id.to_string(),
            target_id: target_id.to_string(),
            observed_value: i128::from(event_count),
            baseline_median: i128::from(self.max_quiet_events),
            baseline_mad: 0,
            deviation_bps,
            suggested_weight_bps: weight_from_deviation_bps(deviation_bps, 2_500),
            explanation: format!(
                "Observed {event_count} events at UTC hour {hour_utc:02}:00 during quiet window {:02}:00..={:02}:59 UTC (max_quiet_events={})",
                self.start_hour_utc, self.end_hour_utc, self.max_quiet_events
            ),
        }))
    }

    /// Evaluates an event count observed at a Unix epoch millisecond timestamp.
    #[must_use]
    pub fn observe_epoch_ms(
        &self,
        tenant_id: &str,
        target_id: &str,
        epoch_ms: u64,
        event_count: u64,
    ) -> Option<OutlierFinding> {
        let hour_utc = ((epoch_ms / 1_000 / 3_600) % 24) as u8;
        self.observe_hour_utc(tenant_id, target_id, hour_utc, event_count)
            .ok()
            .flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_mad_detector_catches_spike_and_handles_zero_mad() -> Result<(), ClouseauError> {
        let mut detector = NumericOutlierDetector::new(10, 5, 35_000, 5)?;
        for v in [100, 102, 98, 101, 99] {
            assert!(detector.observe("acme", "latency-ms", v).is_none());
        }
        // Baseline median=100, MAD=1, threshold=3.5 -> 3. Normal value 103 is fine.
        assert!(detector.observe("acme", "latency-ms", 103).is_none());

        // Spike to 140 should be flagged.
        let finding = detector
            .observe("acme", "latency-ms", 140)
            .ok_or_else(|| ClouseauError::InvalidInput("expected MAD spike finding".to_string()))?;
        assert_eq!(finding.kind, OutlierKind::NumericMadSpike);
        assert_eq!(finding.observed_value, 140);
        assert!(finding.suggested_weight_bps >= 2_500);

        // Constant baseline (MAD == 0) uses min_abs_delta fallback.
        let mut const_detector = NumericOutlierDetector::new(8, 5, 35_000, 10)?;
        for _ in 0..5 {
            assert!(const_detector.observe("acme", "flat-metric", 50).is_none());
        }
        assert!(const_detector.evaluate("acme", "flat-metric", 55).is_none());
        let const_finding = const_detector
            .evaluate("acme", "flat-metric", 60)
            .ok_or_else(|| {
                ClouseauError::InvalidInput("expected zero-MAD fallback finding".to_string())
            })?;
        assert_eq!(const_finding.baseline_mad, 0);
        assert_eq!(const_finding.baseline_median, 50);

        Ok(())
    }

    #[test]
    fn numeric_mad_detector_is_panic_free_on_i128_extremes() -> Result<(), ClouseauError> {
        let mut detector = NumericOutlierDetector::new(8, 5, 35_000, 1)?;
        for v in [i128::MIN, i128::MIN, i128::MIN, i128::MIN, i128::MIN] {
            assert!(detector.observe("acme", "extreme", v).is_none());
        }
        let max_finding = detector
            .observe("acme", "extreme", i128::MAX)
            .ok_or_else(|| {
                ClouseauError::InvalidInput("expected extreme i128 spike".to_string())
            })?;
        assert_eq!(max_finding.observed_value, i128::MAX);
        assert_eq!(max_finding.baseline_median, i128::MIN);

        // Alternating i128::MIN and i128::MAX exercises median midpoint and max u128 MAD scaling.
        let mut mixed = NumericOutlierDetector::new(6, 5, 35_000, 1)?;
        for v in [
            i128::MIN,
            i128::MAX,
            i128::MIN,
            i128::MAX,
            i128::MIN,
            i128::MAX,
        ] {
            let _ = mixed.observe("acme", "extreme-mix", v);
        }
        assert!(mixed.baseline_stats().is_some());
        let _ = mixed.evaluate("acme", "extreme-mix", 0);
        let _ = mixed.evaluate("acme", "extreme-mix", i128::MAX);
        let _ = mixed.evaluate("acme", "extreme-mix", i128::MIN);

        Ok(())
    }

    #[test]
    fn cardinality_burst_detector_enforces_floor_and_multiplier() -> Result<(), ClouseauError> {
        let mut detector = CardinalityBurstDetector::new(10, 5, 25_000, 10)?;
        for c in [2, 2, 3, 2, 2] {
            assert!(detector.observe("acme", "unique-actors", c).is_none());
        }
        // 8 exceeds 2.5x median (5), but is below min_absolute_floor (10) -> suppressed.
        assert!(detector.evaluate("acme", "unique-actors", 8).is_none());

        // 15 meets floor and exceeds 2.5x median -> flagged.
        let finding = detector
            .observe("acme", "unique-actors", 15)
            .ok_or_else(|| {
                ClouseauError::InvalidInput("expected cardinality burst finding".to_string())
            })?;
        assert_eq!(finding.kind, OutlierKind::CardinalityBurst);
        assert_eq!(finding.observed_value, 15);
        assert_eq!(finding.baseline_median, 2);

        Ok(())
    }

    #[test]
    fn quiet_hour_detector_handles_midnight_wrap_around() -> Result<(), ClouseauError> {
        let detector = QuietHourActivityDetector::new(23, 4, 2)?;
        assert!(!detector.is_quiet_hour(22));
        assert!(detector.is_quiet_hour(23));
        assert!(detector.is_quiet_hour(0));
        assert!(detector.is_quiet_hour(4));
        assert!(!detector.is_quiet_hour(5));

        // Outside quiet hours: large burst is ignored.
        assert!(
            detector
                .observe_hour_utc("acme", "db-reads", 14, 500)?
                .is_none()
        );

        // Inside quiet hours but within max_quiet_events: ignored.
        assert!(
            detector
                .observe_hour_utc("acme", "db-reads", 2, 2)?
                .is_none()
        );

        // Inside quiet hours (wrapped midnight) exceeding threshold: flagged.
        let finding = detector
            .observe_hour_utc("acme", "db-reads", 23, 12)?
            .ok_or_else(|| {
                ClouseauError::InvalidInput("expected quiet-hour finding".to_string())
            })?;
        assert_eq!(finding.kind, OutlierKind::QuietHourActivity);
        assert_eq!(finding.observed_value, 12);

        // Epoch ms helper at 01:30:00 UTC (5400s * 1000ms) -> quiet hour 01.
        let epoch_finding = detector
            .observe_epoch_ms("acme", "db-reads", 5_400_000, 9)
            .ok_or_else(|| {
                ClouseauError::InvalidInput("expected epoch quiet-hour finding".to_string())
            })?;
        assert_eq!(epoch_finding.kind, OutlierKind::QuietHourActivity);

        // Invalid hour rejected.
        assert!(QuietHourActivityDetector::new(24, 4, 2).is_err());

        Ok(())
    }
}
