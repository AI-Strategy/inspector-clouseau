//! Low-volume asynchronous background patrol example (`async-patrol` feature).

use std::sync::Arc;
use std::time::Duration;

use inspector_clouseau::{
    ClouseauInspectionSurface, ClouseauSpotCheckCandidate, InspectorClouseauEngine,
    LowVolumePatrolConfig, spawn_low_volume_patrol,
};
use tokio::sync::RwLock;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let engine = Arc::new(RwLock::new(InspectorClouseauEngine::from_master_secret(
        b"example-low-volume-patrol-secret-key-2026",
    )?));

    // Default LowVolumePatrolConfig sleeps 30m..=60.6m between unpredictable VRF stumbles.
    let handle = spawn_low_volume_patrol(
        Arc::clone(&engine),
        LowVolumePatrolConfig::default(),
        |tick_no| {
            vec![ClouseauSpotCheckCandidate {
                surface_hint: ClouseauInspectionSurface::DormantCornerHygiene,
                dormant_grant_age_secs: Some(120),
                max_grant_ttl_secs: Some(3_600),
                ..ClouseauSpotCheckCandidate::minimal(format!("patrol-tick-{tick_no}"), "acme-prod")
            }]
        },
        |receipt, plan| {
            println!(
                "patrol_seq={} verdict={:?} has_healing_plan={}",
                receipt.sequence_no,
                receipt.verdict,
                plan.is_some()
            );
        },
    );

    tokio::time::sleep(Duration::from_millis(50)).await;
    handle.shutdown().await;
    println!("Low-volume patrol shut down cleanly.");
    Ok(())
}
