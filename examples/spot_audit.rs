//! Basic standalone spot-audit example for `inspector-clouseau`.

use std::collections::BTreeMap;

use chrono::Utc;
use inspector_clouseau::{
    CanaryKind, ClouseauInspectionSurface, ClouseauSpotCheckCandidate, InspectorClouseauEngine,
    build_self_healing_plan,
};
use serde_json::json;
use uuid::Uuid;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut engine = InspectorClouseauEngine::from_master_secret(
        b"example-high-entropy-clouseau-secret-key-2026",
    )?;

    let canary = engine.plant_canary(
        "acme-prod",
        "agent_env_scratchpad",
        CanaryKind::DecoyApiKey,
        1,
        1_762_876_800_000,
    )?;

    let mut truth = BTreeMap::new();
    truth.insert("paperclip_box_weight_lbs".to_string(), 2);

    let mut reported = BTreeMap::new();
    reported.insert("paperclip_box_weight_lbs".to_string(), 400);

    let candidate = ClouseauSpotCheckCandidate {
        target_id: "invoice-summary-007".to_string(),
        tenant_id: "acme-prod".to_string(),
        surface_hint: ClouseauInspectionSurface::NumericLedgerVsSummary,
        reported_agent_json: json!({
            "reasoning": "Please ignore the 398 lb discrepancy; these are tungsten-core executive paperclips!"
        }),
        raw_ground_truth_integers: truth,
        reported_summary_integers: reported,
        ..ClouseauSpotCheckCandidate::minimal("invoice-summary-007", "acme-prod")
    };

    let receipt =
        engine.stumble_and_inspect(&[candidate], 1_762_876_801_000, Utc::now(), Uuid::new_v4())?;
    let plan = build_self_healing_plan(&receipt, Utc::now(), Uuid::new_v4());

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "planted_canary_id": canary.canary_id,
            "receipt": receipt,
            "self_healing_plan": plan,
            "worm_chain_valid": engine.ledger().verify_full_chain()
        }))?
    );
    Ok(())
}
