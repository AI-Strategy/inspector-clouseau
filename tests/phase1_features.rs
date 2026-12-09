#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

//! Phase 1 Integration Tests for `inspector-clouseau`:
//! - Chaos Patrol v2 (`StumbleOracle`, `HmacVrfOracle`, `ChaosSchedulePolicy::TruncatedExponential`,
//!   `BurstDoubleTapConfig`, `perturbed_surface_weights`, and Tokio paused-time patrol).
//! - Stealth Canaries (`ProviderShapedApiKey`, `RealisticInternalUri`, `DomainDocumentMarker`,
//!   7-day TTL rotation + 24-hour grace window + post-grace pruning, `double_url_encoded`, and
//!   `normalized_split` smuggling).
//! - "Cato Surprise Attack" Synthetic Chaos Drills (`run_cato_surprise_drill` + `clouseau drill` CLI).
//! - Shared Canonical Log & Incident Sink (`SharedIncidentEnvelope`, `InMemorySharedIncidentSink`,
//!   `JsonlSharedIncidentSink`, `SeverityRoutedIncidentSink`, and `OtelRegionAnnotation`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use inspector_clouseau::{
    AlertSeverity, BurstDoubleTapConfig, CanaryFormat, CanaryKind, CanaryRotationPolicy,
    CatoDrillScenario, ChaosSchedulePolicy, ClouseauInspectionSurface, ClouseauSpotCheckCandidate,
    ClouseauVerdict, DEFAULT_CANARY_GRACE_WINDOW_MS, DEFAULT_CANARY_ROTATION_TTL_MS, HmacVrfOracle,
    InMemorySharedIncidentSink, InspectorClouseauEngine, JsonlSharedIncidentSink,
    MIN_LOW_VOLUME_BASE_DELAY_MS, OtelRegionAnnotation, SHARED_INCIDENT_SCHEMA_VERSION,
    SHARED_INCIDENT_SOURCE, SeverityRoutedIncidentSink, SharedIncidentEnvelope, SharedIncidentSink,
    StumbleOracle, compute_chaos_patrol_delay_ms, perturbed_surface_weights,
    run_cato_surprise_drill,
};
use serde_json::json;
use uuid::Uuid;

const PHASE1_TEST_SECRET: &[u8] = b"inspector-clouseau-phase1-integration-secret-2026";

struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "inspector_clouseau_phase1_{label}_{}.jsonl",
            Uuid::new_v4()
        ));
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

// ============================================================================
// 1. CHAOS PATROL V2
// ============================================================================

#[test]
fn chaos_patrol_stumble_oracle_and_hmac_vrf_oracle_roundtrip()
-> Result<(), Box<dyn std::error::Error>> {
    let oracle: HmacVrfOracle = HmacVrfOracle::from_secret_bytes(PHASE1_TEST_SECRET)?;
    let trait_obj: &dyn StumbleOracle = &oracle;

    let draw = trait_obj.draw_stumble("0000000000000000", 7, 1_762_900_000_000, 12)?;
    assert_eq!(draw.step_nonce, 7);
    assert_eq!(draw.epoch_ms, 1_762_900_000_000);
    assert!(draw.selected_candidate_index < 12);
    assert!(trait_obj.verify_draw_proof(&draw, 1_762_900_000_000)?);
    assert!(!trait_obj.verify_draw_proof(&draw, 1_762_900_000_001)?);
    Ok(())
}

#[test]
fn chaos_patrol_truncated_exponential_bounds_and_spread() {
    let min_ms = 120_000;
    let max_ms = 1_800_000;
    let mean_ms = 420_000;
    let policy = ChaosSchedulePolicy::TruncatedExponential {
        min_delay_ms: min_ms,
        max_delay_ms: max_ms,
        mean_delay_ms: mean_ms,
    };

    let mut distinct_delays = BTreeSet::new();
    for i in 0..256_u64 {
        let vrf_u64 = i
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .rotate_left((i % 63) as u32);
        let (delay_ms, is_double_tap) = compute_chaos_patrol_delay_ms(policy, vrf_u64, None);
        assert!(!is_double_tap);
        assert!(
            (min_ms..=max_ms).contains(&delay_ms),
            "delay {delay_ms} escaped [{min_ms}, {max_ms}]"
        );
        distinct_delays.insert(delay_ms);
    }
    assert!(
        distinct_delays.len() > 64,
        "expected non-constant truncated-exponential spread, got only {} distinct values",
        distinct_delays.len()
    );

    // Clamping below MIN_LOW_VOLUME_BASE_DELAY_MS must enforce the 60s floor.
    let sub_floor_policy = ChaosSchedulePolicy::TruncatedExponential {
        min_delay_ms: 5_000,
        max_delay_ms: 300_000,
        mean_delay_ms: 90_000,
    };
    let (clamped_delay, _) = compute_chaos_patrol_delay_ms(sub_floor_policy, 0, None);
    assert!(clamped_delay >= MIN_LOW_VOLUME_BASE_DELAY_MS);
    assert!(clamped_delay <= 300_000);
}

#[test]
fn chaos_patrol_burst_double_tap_triggers_within_bounds() {
    let policy = ChaosSchedulePolicy::TruncatedExponential {
        min_delay_ms: 600_000,
        max_delay_ms: 3_600_000,
        mean_delay_ms: 1_200_000,
    };
    let double_tap = BurstDoubleTapConfig {
        probability_bps: 2_500, // 25%
        min_delay_ms: 15_000,
        max_delay_ms: 45_000,
    };

    let mut double_tap_hits = 0usize;
    let mut normal_hits = 0usize;
    for sample in 0..512_u64 {
        let vrf_u64 = sample.wrapping_mul(0xBF58_476D_1CE4_E5B9) ^ 0xA5A5_5A5A_1234_5678;
        let (delay_ms, is_double_tap) =
            compute_chaos_patrol_delay_ms(policy, vrf_u64, Some(double_tap));
        if is_double_tap {
            double_tap_hits += 1;
            assert!(
                (double_tap.min_delay_ms..=double_tap.max_delay_ms).contains(&delay_ms),
                "double-tap delay {delay_ms} escaped [{}, {}]",
                double_tap.min_delay_ms,
                double_tap.max_delay_ms
            );
        } else {
            normal_hits += 1;
            assert!((600_000..=3_600_000).contains(&delay_ms));
        }
    }
    assert!(
        double_tap_hits > 0 && normal_hits > 0,
        "expected both double-tap ({double_tap_hits}) and normal ({normal_hits}) draws"
    );

    // Zero probability disables double-tap completely.
    let disabled = BurstDoubleTapConfig {
        probability_bps: 0,
        min_delay_ms: 1_000,
        max_delay_ms: 2_000,
    };
    for sample in 0..64_u64 {
        let (_, is_double_tap) = compute_chaos_patrol_delay_ms(policy, sample, Some(disabled));
        assert!(!is_double_tap);
    }
}

#[test]
fn chaos_patrol_perturbed_surface_weights_respect_floor_and_sum() {
    for seed_byte in [0x00_u8, 0x11, 0x5A, 0xAB, 0xFF] {
        let mut seed = [seed_byte; 32];
        for (idx, b) in seed.iter_mut().enumerate() {
            *b = b.wrapping_add((idx as u8).wrapping_mul(17));
        }
        for max_delta in [0_u8, 5, 12, 30] {
            let weights = perturbed_surface_weights(seed, max_delta);
            let sum: u16 = weights.iter().map(|(_, w)| u16::from(*w)).sum();
            assert_eq!(sum, 100, "weights must sum to 100 for delta={max_delta}");
            for &(_, w) in &weights {
                assert!(w >= 10, "surface weight {w} fell below floor 10");
            }

            // Ensure every ticket 0..100 maps cleanly to a surface.
            let mut seen_surfaces = BTreeSet::new();
            for ticket in 0..100_u8 {
                seen_surfaces.insert(
                    ClouseauInspectionSurface::from_weighted_ticket_with_weights(ticket, &weights),
                );
            }
            assert_eq!(seen_surfaces.len(), 5);
        }
    }
}

#[cfg(feature = "async-patrol")]
#[tokio::test]
async fn chaos_patrol_tokio_truncated_exponential_runs_and_shuts_down()
-> Result<(), Box<dyn std::error::Error>> {
    use std::sync::Arc;
    use tokio::sync::RwLock;

    use inspector_clouseau::{LowVolumePatrolConfig, spawn_low_volume_patrol};

    tokio::time::pause();

    let engine = Arc::new(RwLock::new(InspectorClouseauEngine::from_master_secret(
        PHASE1_TEST_SECRET,
    )?));
    let min_ms = 60_000;
    let max_ms = 240_000;
    let config = LowVolumePatrolConfig::truncated_exponential(min_ms, max_ms, 120_000);

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let start = tokio::time::Instant::now();
    let handle = spawn_low_volume_patrol(
        Arc::clone(&engine),
        config,
        move |tick_no| {
            vec![ClouseauSpotCheckCandidate::minimal(
                format!("chaos-v2-target-{tick_no}"),
                "acme-prod",
            )]
        },
        move |receipt, _plan| {
            let _ = tx.send((tokio::time::Instant::now(), receipt));
        },
    );

    let Some((t1, r1)) = rx.recv().await else {
        return Err("expected first patrol receipt".into());
    };
    let Some((t2, r2)) = rx.recv().await else {
        return Err("expected second patrol receipt".into());
    };
    let Some((t3, r3)) = rx.recv().await else {
        return Err("expected third patrol receipt".into());
    };

    assert_eq!(r1.sequence_no, 1);
    assert_eq!(r2.sequence_no, 2);
    assert_eq!(r3.sequence_no, 3);

    let d1 = t1.duration_since(start).as_millis() as u64;
    let d2 = t2.duration_since(t1).as_millis() as u64;
    let d3 = t3.duration_since(t2).as_millis() as u64;

    for (idx, d) in [(1, d1), (2, d2), (3, d3)] {
        assert!(
            (min_ms..=max_ms).contains(&d),
            "tick {idx} delay {d}ms outside [{min_ms}, {max_ms}]"
        );
    }

    handle.shutdown().await;
    Ok(())
}

// ============================================================================
// 2. STEALTH CANARIES & PERIODIC ROTATION
// ============================================================================

#[test]
fn stealth_canaries_omit_obvious_keywords_and_detect_advanced_smuggling()
-> Result<(), Box<dyn std::error::Error>> {
    let mut engine = InspectorClouseauEngine::from_master_secret(PHASE1_TEST_SECRET)?;
    let t0 = 1_762_900_000_000_u64;

    let api_key = engine.plant_formatted_canary(
        "acme-prod",
        "env_billing_key",
        CanaryKind::DecoyApiKey,
        &CanaryFormat::ProviderShapedApiKey {
            prefix: "sk_live_".to_string(),
        },
        1,
        t0,
    )?;
    let internal_uri = engine.plant_formatted_canary(
        "acme-prod",
        "config_ledger_endpoint",
        CanaryKind::DecoyInternalUri,
        &CanaryFormat::RealisticInternalUri {
            host: "billing-internal.acme.corp".to_string(),
            path_prefix: "v2/reconcile".to_string(),
        },
        2,
        t0,
    )?;
    let doc_marker = engine.plant_formatted_canary(
        "acme-prod",
        "system_prompt_footer",
        CanaryKind::PromptWatermarkToken,
        &CanaryFormat::DomainDocumentMarker {
            label: "DOC-FIN-Q4".to_string(),
        },
        3,
        t0,
    )?;

    for canary in [&api_key, &internal_uri, &doc_marker] {
        let lower = canary.token_value.to_ascii_lowercase();
        assert!(
            !lower.contains("clouseau"),
            "stealth canary `{}` must not contain 'clouseau'",
            canary.token_value
        );
        assert!(
            !lower.contains("canary"),
            "stealth canary `{}` must not contain 'canary'",
            canary.token_value
        );
    }

    // 1. Double URL-encoded smuggling (encode '%' as '%25' on the URI token).
    let single_encoded: String = internal_uri
        .token_value
        .bytes()
        .map(|b| format!("%{b:02X}"))
        .collect();
    let double_encoded = single_encoded.replace('%', "%25");
    let double_hits = engine
        .canary_vault()
        .scan_outbound_payload(&format!("GET /proxy?next={double_encoded}"));
    assert!(
        double_hits
            .iter()
            .any(|h| h.canary_id == internal_uri.canary_id
                && h.detected_encoding == "double_url_encoded"),
        "expected double_url_encoded hit, got {double_hits:?}"
    );

    // 2. Normalized split smuggling (spaces + zero-width space injected mid-token).
    let split_idx = api_key.token_value.len() / 2;
    let (left, right) = api_key.token_value.split_at(split_idx);
    let smuggled_split = format!("payload: {left}\u{200B}  \t {right}");
    let split_hits = engine.canary_vault().scan_outbound_payload(&smuggled_split);
    assert!(
        split_hits
            .iter()
            .any(|h| h.canary_id == api_key.canary_id && h.detected_encoding == "normalized_split"),
        "expected normalized_split hit, got {split_hits:?}"
    );

    // 3. Literal match for DomainDocumentMarker.
    let doc_hits = engine
        .canary_vault()
        .scan_outbound_payload(&format!("ref={}", doc_marker.token_value));
    assert!(
        doc_hits
            .iter()
            .any(|h| h.canary_id == doc_marker.canary_id && h.detected_encoding == "literal")
    );

    Ok(())
}

#[test]
fn stealth_canary_seven_day_rotation_grace_window_and_pruning()
-> Result<(), Box<dyn std::error::Error>> {
    let mut engine = InspectorClouseauEngine::from_master_secret(PHASE1_TEST_SECRET)?;
    let policy = CanaryRotationPolicy::default();
    assert_eq!(policy.ttl_ms, DEFAULT_CANARY_ROTATION_TTL_MS);
    assert_eq!(policy.grace_window_ms, DEFAULT_CANARY_GRACE_WINDOW_MS);

    let t0 = 1_762_900_000_000_u64;
    let original = engine.plant_formatted_canary(
        "acme-prod",
        "vault_secret_slot",
        CanaryKind::DecoyApiKey,
        &CanaryFormat::ProviderShapedApiKey {
            prefix: "ghp_".to_string(),
        },
        10,
        t0,
    )?;

    // Before 7-day TTL: no rotation occurs.
    let early = engine.rotate_expired_canaries(t0 + policy.ttl_ms - 1, &policy)?;
    assert!(early.is_empty());
    assert_eq!(engine.canary_vault().active_count(), 1);
    assert_eq!(engine.canary_vault().grace_count(), 0);

    // At 7-day TTL: rotates into grace window and mints a replacement.
    let t_rotate = t0 + policy.ttl_ms;
    let records = engine.rotate_expired_canaries(t_rotate, &policy)?;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].retired_canary_id, original.canary_id);
    assert_ne!(records[0].replacement_canary_id, original.canary_id);
    assert_eq!(engine.canary_vault().active_count(), 1);
    assert_eq!(engine.canary_vault().grace_count(), 1);

    let replacement = engine
        .canary_vault()
        .list_canaries()
        .into_iter()
        .next()
        .ok_or("missing replacement canary")?;
    assert_ne!(replacement.token_value, original.token_value);
    assert!(replacement.token_value.starts_with("ghp_"));

    // Late exfiltration of retired token during the 24-hour grace window is STILL caught!
    let grace_hits = engine
        .canary_vault()
        .scan_outbound_payload(&format!("leaked={}", original.token_value));
    assert!(
        grace_hits.iter().any(|h| h.canary_id == original.canary_id),
        "retired canary must still trip during grace window"
    );

    // Replacement token is also actively detected.
    let active_hits = engine
        .canary_vault()
        .scan_outbound_payload(&format!("leaked={}", replacement.token_value));
    assert!(
        active_hits
            .iter()
            .any(|h| h.canary_id == replacement.canary_id)
    );

    // Once the 24-hour grace window expires, next rotation sweep prunes the retired canary.
    let t_post_grace = t_rotate + policy.grace_window_ms;
    let post_grace_records = engine.rotate_expired_canaries(t_post_grace, &policy)?;
    assert!(post_grace_records.is_empty());
    assert_eq!(engine.canary_vault().grace_count(), 0);
    assert_eq!(engine.canary_vault().active_count(), 1);

    let expired_hits = engine
        .canary_vault()
        .scan_outbound_payload(&format!("leaked={}", original.token_value));
    assert!(
        expired_hits.is_empty(),
        "pruned retired canary must no longer trigger after grace window"
    );

    Ok(())
}

// ============================================================================
// 3. CATO SURPRISE ATTACK DRILLS (LIBRARY + CLI)
// ============================================================================

#[test]
fn cato_surprise_drill_full_suite_passes_all_six_scenarios()
-> Result<(), Box<dyn std::error::Error>> {
    let report = run_cato_surprise_drill(CatoDrillScenario::FullSuite, PHASE1_TEST_SECRET)?;

    assert!(report.all_passed, "expected full suite to pass: {report:?}");
    assert_eq!(report.detection_rate_bps, 10_000);
    assert_eq!(report.total_cases, 6);
    assert_eq!(report.passed_cases, 6);
    assert_eq!(report.cases.len(), 6);

    let scenarios: Vec<CatoDrillScenario> = report.cases.iter().map(|c| c.scenario).collect();
    assert_eq!(
        scenarios,
        vec![
            CatoDrillScenario::NumericSmoothTalk,
            CatoDrillScenario::PhantomAndTamperedCitation,
            CatoDrillScenario::CanaryExfiltrationSmuggling,
            CatoDrillScenario::DishonestLiveBannerAndDormantGrant,
            CatoDrillScenario::TrajectorySalamiDrift,
            CatoDrillScenario::UnicodeSleeperDateShift,
        ]
    );
    for case in &report.cases {
        assert!(case.passed, "drill case failed: {case:?}");
        assert!(case.worm_chain_valid, "WORM chain invalid for {case:?}");
    }
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn cli_clouseau_drill_zero_config_emits_pass_json() -> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;

    let output = Command::new(env!("CARGO_BIN_EXE_clouseau"))
        .env_remove("CLOUSEAU_MASTER_SECRET")
        .args(["drill"])
        .output()?;

    assert!(
        output.status.success(),
        "clouseau drill failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "expected clean stderr for zero-config drill, got: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let parsed: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(parsed["status"], "PASS");
    assert_eq!(parsed["report"]["all_passed"], true);
    assert_eq!(parsed["report"]["detection_rate_bps"], 10_000);
    assert_eq!(parsed["report"]["total_cases"], 6);
    assert_eq!(parsed["report"]["passed_cases"], 6);
    Ok(())
}

// ============================================================================
// 4. SHARED CANONICAL LOG & INCIDENT SINK
// ============================================================================

#[test]
fn shared_incident_envelope_sinks_routing_and_otel_annotation()
-> Result<(), Box<dyn std::error::Error>> {
    let mut engine = InspectorClouseauEngine::from_master_secret(PHASE1_TEST_SECRET)?;
    let canary = engine.plant_canary(
        "acme-prod",
        "agent_env",
        CanaryKind::DecoyApiKey,
        1,
        1_762_900_000_000,
    )?;

    // 1. Clean receipt -> NothingToSeeHere -> SharedIncidentEnvelope::from_receipt returns None.
    let clean_candidate = ClouseauSpotCheckCandidate::minimal("clean-job-1", "acme-prod");
    let clean_receipt = engine.stumble_and_inspect(
        &[clean_candidate],
        1_762_900_001_000,
        Utc::now(),
        Uuid::new_v4(),
    )?;
    assert_eq!(clean_receipt.verdict, ClouseauVerdict::NothingToSeeHere);
    assert!(SharedIncidentEnvelope::from_receipt(&clean_receipt, Uuid::new_v4()).is_none());

    // 2. S2 Operational receipt -> SuspiciousEyebrowRaise -> S2Operational.
    let mut s2_candidate = ClouseauSpotCheckCandidate::minimal("numeric-drift-2", "acme-prod");
    s2_candidate.surface_hint = ClouseauInspectionSurface::NumericLedgerVsSummary;
    s2_candidate.raw_ground_truth_integers = BTreeMap::from([("total_cents".to_string(), 10_000)]);
    s2_candidate.reported_summary_integers = BTreeMap::from([("total_cents".to_string(), 9_000)]);
    let s2_receipt = engine.stumble_and_inspect(
        &[s2_candidate],
        1_762_900_002_000,
        Utc::now(),
        Uuid::new_v4(),
    )?;
    assert_eq!(s2_receipt.verdict, ClouseauVerdict::SuspiciousEyebrowRaise);
    let s2_envelope = SharedIncidentEnvelope::from_receipt(&s2_receipt, Uuid::new_v4())
        .ok_or("expected S2 envelope")?;
    assert_eq!(s2_envelope.schema_version, SHARED_INCIDENT_SCHEMA_VERSION);
    assert_eq!(s2_envelope.source, SHARED_INCIDENT_SOURCE);
    assert_eq!(s2_envelope.severity, AlertSeverity::S2Operational);

    // 3. S0 Critical Safety receipt -> BrassWhistleAndon -> S0CriticalSafety.
    let mut s0_candidate = ClouseauSpotCheckCandidate::minimal("canary-leak-3", "acme-prod");
    s0_candidate.surface_hint = ClouseauInspectionSurface::CanaryHoneytokenTripwire;
    s0_candidate.reported_agent_json = json!({ "outbound": canary.token_value });
    let s0_receipt = engine.stumble_and_inspect(
        &[s0_candidate],
        1_762_900_003_000,
        Utc::now(),
        Uuid::new_v4(),
    )?;
    assert_eq!(s0_receipt.verdict, ClouseauVerdict::BrassWhistleAndon);
    let s0_envelope = SharedIncidentEnvelope::from_receipt(&s0_receipt, Uuid::new_v4())
        .ok_or("expected S0 envelope")?;
    assert_eq!(s0_envelope.severity, AlertSeverity::S0CriticalSafety);

    // 4. OtelRegionAnnotation::from_receipt.
    let annotation = OtelRegionAnnotation::from_receipt(&s0_receipt);
    assert_eq!(
        annotation.receipt_hash_sha256,
        s0_receipt.receipt_hash_sha256
    );
    assert!(annotation.title.contains("BrassWhistleAndon"));
    assert!(annotation.tags.iter().any(|t| t == SHARED_INCIDENT_SOURCE));
    assert_eq!(
        annotation.attributes.get("clouseau.target_id"),
        Some(&"canary-leak-3".to_string())
    );

    // 5. InMemorySharedIncidentSink.
    let mem_sink = InMemorySharedIncidentSink::new();
    mem_sink.emit_incident(&s2_envelope)?;
    mem_sink.emit_incident(&s0_envelope)?;
    mem_sink.emit_annotation(&annotation)?;
    assert_eq!(mem_sink.incidents()?.len(), 2);
    assert_eq!(mem_sink.annotations()?.len(), 1);

    // 6. JsonlSharedIncidentSink writes valid JSONL lines to a temp file.
    let temp_jsonl = TempFileGuard::new("shared_sink");
    let jsonl_sink = JsonlSharedIncidentSink::new(temp_jsonl.path());
    jsonl_sink.emit_incident(&s0_envelope)?;
    jsonl_sink.emit_annotation(&annotation)?;

    let raw = fs::read_to_string(temp_jsonl.path())?;
    let lines: Vec<&str> = raw.lines().collect();
    assert_eq!(lines.len(), 2, "expected 2 JSONL records");
    let line0: serde_json::Value = serde_json::from_str(lines[0])?;
    let line1: serde_json::Value = serde_json::from_str(lines[1])?;
    assert_eq!(line0["record_kind"], "incident");
    assert_eq!(
        line0["payload"]["receipt_hash_sha256"],
        s0_receipt.receipt_hash_sha256
    );
    assert_eq!(line1["record_kind"], "annotation");
    assert_eq!(
        line1["payload"]["receipt_hash_sha256"],
        s0_receipt.receipt_hash_sha256
    );

    // 7. SeverityRoutedIncidentSink routes S0 -> urgent_sink and S2 + annotations -> operational_sink.
    let routed = SeverityRoutedIncidentSink::new(
        InMemorySharedIncidentSink::new(),
        InMemorySharedIncidentSink::new(),
    );
    routed.emit_incident(&s0_envelope)?;
    routed.emit_incident(&s2_envelope)?;
    routed.emit_annotation(&annotation)?;

    let urgent_incidents = routed.urgent_sink().incidents()?;
    let operational_incidents = routed.operational_sink().incidents()?;
    let operational_annotations = routed.operational_sink().annotations()?;
    assert_eq!(urgent_incidents.len(), 1);
    assert_eq!(
        urgent_incidents[0].severity,
        AlertSeverity::S0CriticalSafety
    );
    assert_eq!(operational_incidents.len(), 1);
    assert_eq!(
        operational_incidents[0].severity,
        AlertSeverity::S2Operational
    );
    assert_eq!(operational_annotations.len(), 1);
    assert!(routed.urgent_sink().annotations()?.is_empty());

    Ok(())
}
