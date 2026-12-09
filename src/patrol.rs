//! Optional Low-Volume Asynchronous Background Patrol (`async-patrol` feature).
//!
//! Runs Inspector Clouseau on a Tokio background task that sleeps for VRF-scaled unpredictable
//! intervals (defaulting to **30.0–60.6 minutes**, ~1–2 patrols/hour) so low-volume systems
//! get continuous random-walk auditing with zero idle CPU burn.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::Utc;
use tokio::sync::{RwLock, watch};
use tracing::{info, warn};
use uuid::Uuid;

use crate::{
    ClouseauCaseFileReceipt, ClouseauSpotCheckCandidate, InspectorClouseauEngine,
    reporting::TelemetryRedactionPolicy,
    responder::{SelfHealingPlan, build_self_healing_plan},
    sampler::{
        BurstDoubleTapConfig, ChaosSchedulePolicy, DEFAULT_LOW_VOLUME_BASE_DELAY_MS,
        DEFAULT_LOW_VOLUME_VRF_JITTER_MULTIPLIER, compute_chaos_patrol_delay_ms,
        compute_low_volume_patrol_delay_ms,
    },
};

#[cfg(feature = "sealed-reporting")]
use crate::{
    envelope::{EnvelopeSealer, SealedForensicEnvelope, SealedPayloadKind},
    reporting::ForensicCasePayload,
};

/// Configuration for the low-volume asynchronous background patrol loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LowVolumePatrolConfig {
    /// Minimum base sleep between patrols in milliseconds (default: 30 minutes).
    pub base_delay_ms: u64,
    /// Multiplier applied to raw VRF jitter (`0..=46,000 ms`, default: `40`).
    pub vrf_jitter_multiplier: u64,
    /// Optional Chaos Patrol v2 scheduling policy. When `None`, preserves the legacy affine
    /// low-volume schedule derived from `base_delay_ms` and `vrf_jitter_multiplier`.
    pub schedule_policy: Option<ChaosSchedulePolicy>,
    /// Optional burst double-tap configuration for rare short follow-up patrols.
    pub burst_double_tap: Option<BurstDoubleTapConfig>,
}

impl Default for LowVolumePatrolConfig {
    fn default() -> Self {
        Self {
            base_delay_ms: DEFAULT_LOW_VOLUME_BASE_DELAY_MS,
            vrf_jitter_multiplier: DEFAULT_LOW_VOLUME_VRF_JITTER_MULTIPLIER,
            schedule_policy: None,
            burst_double_tap: None,
        }
    }
}

impl LowVolumePatrolConfig {
    /// Creates a Chaos Patrol v2 configuration using a memoryless truncated-exponential schedule
    /// bounded strictly within `[min_delay_ms.max(MIN_LOW_VOLUME_BASE_DELAY_MS), max_delay_ms]`.
    #[must_use]
    pub const fn truncated_exponential(
        min_delay_ms: u64,
        max_delay_ms: u64,
        mean_delay_ms: u64,
    ) -> Self {
        Self {
            base_delay_ms: min_delay_ms,
            vrf_jitter_multiplier: DEFAULT_LOW_VOLUME_VRF_JITTER_MULTIPLIER,
            schedule_policy: Some(ChaosSchedulePolicy::TruncatedExponential {
                min_delay_ms,
                max_delay_ms,
                mean_delay_ms,
            }),
            burst_double_tap: None,
        }
    }

    /// Attaches a burst double-tap configuration to this patrol configuration.
    #[must_use]
    pub const fn with_burst_double_tap(mut self, burst_double_tap: BurstDoubleTapConfig) -> Self {
        self.burst_double_tap = Some(burst_double_tap);
        self
    }
}

/// Handle to a running background patrol task, supporting clean graceful shutdown.
pub struct PatrolHandle {
    shutdown_tx: watch::Sender<bool>,
    join_handle: tokio::task::JoinHandle<()>,
}

impl PatrolHandle {
    /// Signals the background patrol loop to exit cleanly and awaits its termination.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.join_handle.await;
    }
}

fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_762_876_800_000, |d| d.as_millis() as u64)
}

fn vrf_u64_from_proof_hex(vrf_proof_hex: &str, fallback_delay_ms: u64) -> u64 {
    if let Ok(bytes) = hex::decode(vrf_proof_hex) {
        if bytes.len() >= 24 {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&bytes[16..24]);
            return u64::from_be_bytes(buf);
        }
        if bytes.len() >= 8 {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&bytes[0..8]);
            return u64::from_be_bytes(buf);
        }
    }
    fallback_delay_ms.saturating_sub(1_500)
}

fn resolve_patrol_sleep_ms(
    vrf_proof_hex: Option<&str>,
    vrf_raw_delay_ms: u64,
    config: LowVolumePatrolConfig,
) -> u64 {
    if config.schedule_policy.is_none() && config.burst_double_tap.is_none() {
        return compute_low_volume_patrol_delay_ms(
            vrf_raw_delay_ms,
            config.base_delay_ms,
            config.vrf_jitter_multiplier,
        );
    }

    let policy = config
        .schedule_policy
        .unwrap_or(ChaosSchedulePolicy::AffineLowVolume {
            base_delay_ms: config.base_delay_ms,
            vrf_jitter_multiplier: config.vrf_jitter_multiplier,
        });
    let vrf_u64 = vrf_proof_hex.map_or_else(
        || vrf_raw_delay_ms.saturating_sub(1_500),
        |proof_hex| vrf_u64_from_proof_hex(proof_hex, vrf_raw_delay_ms),
    );
    let (delay_ms, _is_double_tap) =
        compute_chaos_patrol_delay_ms(policy, vrf_u64, config.burst_double_tap);
    delay_ms
}

fn vrf_patrol_delay_from_engine(
    engine: &InspectorClouseauEngine,
    step_nonce: u64,
    config: LowVolumePatrolConfig,
) -> u64 {
    let head = engine.ledger().head_hash_sha256();
    match engine
        .sampler()
        .draw_stumble(head, step_nonce, current_epoch_ms(), 1)
    {
        Ok(draw) => resolve_patrol_sleep_ms(
            Some(&draw.vrf_proof_hex),
            draw.next_stumble_delay_ms,
            config,
        ),
        Err(_) => resolve_patrol_sleep_ms(None, 1_500, config),
    }
}

/// Spawns an autonomous, low-volume VRF-jittered background patrol loop on the current Tokio
/// runtime.
///
/// - `candidate_provider(tick_no)` supplies the read-only pool of candidate artifacts to audit.
/// - `on_result(receipt, optional_self_healing_plan)` receives every WORM case receipt and any
///   generated [`SelfHealingPlan`].
pub fn spawn_low_volume_patrol<F, C>(
    engine: Arc<RwLock<InspectorClouseauEngine>>,
    config: LowVolumePatrolConfig,
    candidate_provider: F,
    on_result: C,
) -> PatrolHandle
where
    F: Fn(u64) -> Vec<ClouseauSpotCheckCandidate> + Send + Sync + 'static,
    C: Fn(ClouseauCaseFileReceipt, Option<SelfHealingPlan>) + Send + Sync + 'static,
{
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let join_handle = tokio::spawn(async move {
        let mut tick_no: u64 = 0;
        let mut sleep_ms = {
            let guard = engine.read().await;
            vrf_patrol_delay_from_engine(&guard, 0, config)
        };

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(sleep_ms)) => {
                    tick_no = tick_no.saturating_add(1);
                    let candidates = candidate_provider(tick_no);
                    if candidates.is_empty() {
                        let guard = engine.read().await;
                        sleep_ms = vrf_patrol_delay_from_engine(&guard, tick_no, config);
                        continue;
                    }
                    let mut guard = engine.write().await;
                    match guard.stumble_and_inspect(
                        &candidates,
                        current_epoch_ms(),
                        Utc::now(),
                        Uuid::new_v4(),
                    ) {
                        Ok(receipt) => {
                            sleep_ms = resolve_patrol_sleep_ms(
                                Some(&receipt.vrf_proof_hex),
                                receipt.next_stumble_delay_ms,
                                config,
                            );
                            let plan = build_self_healing_plan(&receipt, Utc::now(), Uuid::new_v4());
                            match guard.redaction_policy() {
                                TelemetryRedactionPolicy::Stealth => {
                                    info!(
                                        event = "clouseau_patrol_heartbeat",
                                        sequence_no = receipt.sequence_no,
                                        receipt_hash_blake3 = %receipt.receipt_hash_blake3,
                                        "Inspector Clouseau patrol heartbeat"
                                    );
                                }
                                TelemetryRedactionPolicy::RedactedOperational => {
                                    let view = guard.operational_view(&receipt);
                                    info!(
                                        event = "clouseau_low_volume_patrol_tick",
                                        sequence_no = view.sequence_no,
                                        target_pseudonym_hmac = ?view.target_pseudonym_hmac,
                                        tenant_pseudonym_hmac = ?view.tenant_pseudonym_hmac,
                                        forensic_payload_blake3 = %view.forensic_payload_blake3,
                                        "Inspector Clouseau background patrol tick completed"
                                    );
                                }
                                #[cfg(debug_assertions)]
                                TelemetryRedactionPolicy::DebugLocalOnly => {
                                    info!(
                                        event = "clouseau_low_volume_patrol_tick",
                                        tick_no = tick_no,
                                        sequence_no = receipt.sequence_no,
                                        surface = ?receipt.surface,
                                        verdict = ?receipt.verdict,
                                        "Inspector Clouseau background patrol tick completed"
                                    );
                                }
                            }
                            drop(guard);
                            on_result(receipt, plan);
                        }
                        Err(_err) => {
                            sleep_ms = vrf_patrol_delay_from_engine(&guard, tick_no, config);
                            match guard.redaction_policy() {
                                TelemetryRedactionPolicy::Stealth => {
                                    info!(
                                        event = "clouseau_patrol_heartbeat",
                                        sequence_no = guard.ledger().total_stumbles(),
                                        receipt_hash_blake3 = "chaff",
                                        "Inspector Clouseau patrol heartbeat"
                                    );
                                }
                                TelemetryRedactionPolicy::RedactedOperational => {
                                    warn!(
                                        event = "clouseau_low_volume_patrol_error",
                                        "Inspector Clouseau background patrol tick failed"
                                    );
                                }
                                #[cfg(debug_assertions)]
                                TelemetryRedactionPolicy::DebugLocalOnly => {
                                    warn!(
                                        event = "clouseau_low_volume_patrol_error",
                                        tick_no = tick_no,
                                        error = %_err,
                                        "Inspector Clouseau background patrol tick failed"
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
    });

    PatrolHandle {
        shutdown_tx,
        join_handle,
    }
}

/// Spawns an interception-resistant, constant-shape sealed background patrol loop
/// (`async-patrol` + `sealed-reporting`).
///
/// Emits **exactly one** fixed-size [`SealedForensicEnvelope`] on every VRF tick—including
/// `ChaffHeartbeat` frames when `candidate_provider` returns an empty pool or an inspection
/// error occurs—so wire observers cannot distinguish chaff, clean stumbles, or `BrassWhistleAndon`
/// breaches by packet size or cadence. Sealed frame emission is strictly decoupled from any
/// downstream synchronous `SelfHealingResponder` execution.
#[cfg(feature = "sealed-reporting")]
pub fn spawn_sealed_low_volume_patrol<F, S>(
    engine: Arc<RwLock<InspectorClouseauEngine>>,
    sealer: Arc<tokio::sync::Mutex<EnvelopeSealer>>,
    config: LowVolumePatrolConfig,
    candidate_provider: F,
    on_envelope: S,
) -> PatrolHandle
where
    F: Fn(u64) -> Vec<ClouseauSpotCheckCandidate> + Send + Sync + 'static,
    S: Fn(SealedForensicEnvelope) + Send + Sync + 'static,
{
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let join_handle = tokio::spawn(async move {
        let mut tick_no: u64 = 0;
        let mut sleep_ms = {
            let guard = engine.read().await;
            vrf_patrol_delay_from_engine(&guard, 0, config)
        };

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(sleep_ms)) => {
                    tick_no = tick_no.saturating_add(1);
                    let emitted_at = current_epoch_ms();
                    let candidates = candidate_provider(tick_no);

                    let payload = if candidates.is_empty() {
                        let guard = engine.read().await;
                        sleep_ms = vrf_patrol_delay_from_engine(&guard, tick_no, config);
                        EnvelopeSealer::generate_chaff_payload()
                    } else {
                        let mut guard = engine.write().await;
                        match guard.stumble_and_inspect(
                            &candidates,
                            emitted_at,
                            Utc::now(),
                            Uuid::new_v4(),
                        ) {
                            Ok(receipt) => {
                                sleep_ms = resolve_patrol_sleep_ms(
                                    Some(&receipt.vrf_proof_hex),
                                    receipt.next_stumble_delay_ms,
                                    config,
                                );
                                let plan = build_self_healing_plan(&receipt, Utc::now(), Uuid::new_v4());
                                SealedPayloadKind::ForensicCase(Box::new(
                                    ForensicCasePayload::from_receipt_internal(receipt, plan),
                                ))
                            }
                            Err(_) => {
                                sleep_ms = vrf_patrol_delay_from_engine(&guard, tick_no, config);
                                EnvelopeSealer::generate_chaff_payload()
                            }
                        }
                    };

                    let sealed = {
                        let mut sealer_guard = sealer.lock().await;
                        sealer_guard.seal(&payload, emitted_at)
                    };
                    if let Ok(envelope) = sealed {
                        on_envelope(envelope);
                    }
                }
            }
        }
    });

    PatrolHandle {
        shutdown_tx,
        join_handle,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sampler::MIN_LOW_VOLUME_BASE_DELAY_MS;

    #[test]
    fn low_volume_patrol_config_defaults_and_builders() {
        let def = LowVolumePatrolConfig::default();
        assert_eq!(def.base_delay_ms, DEFAULT_LOW_VOLUME_BASE_DELAY_MS);
        assert_eq!(
            def.vrf_jitter_multiplier,
            DEFAULT_LOW_VOLUME_VRF_JITTER_MULTIPLIER
        );
        assert_eq!(def.schedule_policy, None);
        assert_eq!(def.burst_double_tap, None);

        let dt = BurstDoubleTapConfig {
            probability_bps: 1_500,
            min_delay_ms: 5_000,
            max_delay_ms: 20_000,
        };
        let cfg = LowVolumePatrolConfig::truncated_exponential(60_000, 900_000, 240_000)
            .with_burst_double_tap(dt);
        assert_eq!(
            cfg.schedule_policy,
            Some(ChaosSchedulePolicy::TruncatedExponential {
                min_delay_ms: 60_000,
                max_delay_ms: 900_000,
                mean_delay_ms: 240_000,
            })
        );
        assert_eq!(cfg.burst_double_tap, Some(dt));
    }

    #[test]
    fn vrf_patrol_delay_honors_chaos_policy_and_double_tap() -> Result<(), crate::ClouseauError> {
        let engine = InspectorClouseauEngine::from_master_secret(
            b"clouseau-patrol-v2-unit-test-secret-2026",
        )?;

        let exp_cfg = LowVolumePatrolConfig::truncated_exponential(60_000, 300_000, 120_000);
        for nonce in 0..32_u64 {
            let delay = vrf_patrol_delay_from_engine(&engine, nonce, exp_cfg);
            assert!(
                (MIN_LOW_VOLUME_BASE_DELAY_MS..=300_000).contains(&delay),
                "truncated exponential delay out of range: {delay}"
            );
        }

        let always_dt =
            LowVolumePatrolConfig::default().with_burst_double_tap(BurstDoubleTapConfig {
                probability_bps: 10_000,
                min_delay_ms: 3_000,
                max_delay_ms: 9_000,
            });
        for nonce in 0..16_u64 {
            let delay = vrf_patrol_delay_from_engine(&engine, nonce, always_dt);
            assert!((3_000..=9_000).contains(&delay));
        }
        Ok(())
    }
}
