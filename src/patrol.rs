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
    responder::{SelfHealingPlan, build_self_healing_plan},
    sampler::{
        DEFAULT_LOW_VOLUME_BASE_DELAY_MS, DEFAULT_LOW_VOLUME_VRF_JITTER_MULTIPLIER,
        compute_low_volume_patrol_delay_ms,
    },
};

/// Configuration for the low-volume asynchronous background patrol loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LowVolumePatrolConfig {
    /// Minimum base sleep between patrols in milliseconds (default: 30 minutes).
    pub base_delay_ms: u64,
    /// Multiplier applied to raw VRF jitter (`0..=46,000 ms`, default: `40`).
    pub vrf_jitter_multiplier: u64,
}

impl Default for LowVolumePatrolConfig {
    fn default() -> Self {
        Self {
            base_delay_ms: DEFAULT_LOW_VOLUME_BASE_DELAY_MS,
            vrf_jitter_multiplier: DEFAULT_LOW_VOLUME_VRF_JITTER_MULTIPLIER,
        }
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

fn vrf_patrol_delay_from_engine(
    engine: &InspectorClouseauEngine,
    step_nonce: u64,
    config: LowVolumePatrolConfig,
) -> u64 {
    let head = engine.ledger().head_hash_sha256();
    let vrf_raw_delay_ms = engine
        .sampler()
        .draw_stumble(head, step_nonce, current_epoch_ms(), 1)
        .map_or(1_500, |draw| draw.next_stumble_delay_ms);
    compute_low_volume_patrol_delay_ms(
        vrf_raw_delay_ms,
        config.base_delay_ms,
        config.vrf_jitter_multiplier,
    )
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
                            sleep_ms = compute_low_volume_patrol_delay_ms(
                                receipt.next_stumble_delay_ms,
                                config.base_delay_ms,
                                config.vrf_jitter_multiplier,
                            );
                            let plan = build_self_healing_plan(&receipt, Utc::now(), Uuid::new_v4());
                            info!(
                                event = "clouseau_low_volume_patrol_tick",
                                tick_no = tick_no,
                                sequence_no = receipt.sequence_no,
                                surface = ?receipt.surface,
                                verdict = ?receipt.verdict,
                                "Inspector Clouseau background patrol tick completed"
                            );
                            drop(guard);
                            on_result(receipt, plan);
                        }
                        Err(err) => {
                            sleep_ms = vrf_patrol_delay_from_engine(&guard, tick_no, config);
                            warn!(
                                event = "clouseau_low_volume_patrol_error",
                                tick_no = tick_no,
                                error = %err,
                                "Inspector Clouseau background patrol tick failed"
                            );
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
