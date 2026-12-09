#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use chrono::Utc;
use inspector_clouseau::{
    AlertSeverity, BoundedClueGraph, BoundedClueWindow, CardinalityBurstDetector, ClouseauError,
    ClouseauSpotCheckCandidate, ClouseauVerdict, ClueEntityKey, ClueGraphConfig, ClueSensor,
    CoreSecurityClaim, CoreSecurityReconciliationSensor, FileHashDriftSensor, HybridWalkMode,
    InMemorySharedIncidentSink, InspectorClouseauEngine, JsonlAuditTailSensor, JsonlFsyncWormStore,
    MAX_CLUE_RISK_BPS, MIN_UNGUIDED_CHAOS_FLOOR_BPS, NumericOutlierDetector, OutlierKind,
    QuietHourActivityDetector, SensorQuery, SharedIncidentEnvelope, SharedIncidentSink, WeakClue,
    WormLedgerStore, correlate_with_literal,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let path = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4()));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn deterministic_vrf_seed(index: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"INSPECTOR_CLOUSEAU_PHASE2_TEST_SEED_V1");
    hasher.update(index.to_le_bytes());
    hasher.finalize().into()
}

#[test]
fn full_independent_roaming_pipeline_end_to_end() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("clouseau-phase2-pipeline")?;
    let mut engine = InspectorClouseauEngine::from_master_secret(
        b"clouseau-phase2-e2e-integration-master-secret-2026",
    )?;
    let glass = engine.magnifying_glass().clone();
    assert!(glass.mutation_authority_disabled());
    assert!(glass.fault_injection_disabled());
    assert!(glass.persuasion_reasoning_blinded());

    // 1. Passive read-only sensors: FileHashDriftSensor, JsonlAuditTailSensor,
    //    and CoreSecurityReconciliationSensor.
    let policy_path = tmp.path().join("policy.toml");
    let baseline_bytes = b"enforce_readonly = true\nmax_grant_ttl_secs = 300\n";
    let baseline_hash = sha256_hex(baseline_bytes);
    fs::write(
        &policy_path,
        b"enforce_readonly = false\nmax_grant_ttl_secs = 86400\n",
    )?;

    let mut expected_hashes = BTreeMap::new();
    expected_hashes.insert(policy_path.clone(), baseline_hash);
    let drift_sensor = FileHashDriftSensor::new("sensor-file-drift", "acme-prod", expected_hashes)?;

    let audit_log_path = tmp.path().join("audit.jsonl");
    fs::write(
        &audit_log_path,
        concat!(
            "{\"tenant_id\":\"acme-prod\",\"target_id\":\"svc-payments\",\"actor_id\":\"agent-7\",\"event\":\"normal_read\"}\n",
            "{\"tenant_id\":\"acme-prod\",\"target_id\":\"svc-payments\",\"actor_id\":\"agent-7\",\"event\":\"guardrail_disabled\",\"severity\":\"critical\"}\n",
            "{\"tenant_id\":\"acme-prod\",\"truncated_line\":\n"
        ),
    )?;
    let tail_sensor = JsonlAuditTailSensor::new("sensor-audit-tail", "acme-prod", audit_log_path)?;

    let mut claimed_metrics = BTreeMap::new();
    claimed_metrics.insert("unsettled_discrepancy_cents".to_string(), 0);
    let mut ground_truth_metrics = BTreeMap::new();
    ground_truth_metrics.insert("unsettled_discrepancy_cents".to_string(), 425_000);

    let recon_sensor = CoreSecurityReconciliationSensor::new(
        "sensor-core-recon",
        CoreSecurityClaim {
            tenant_id: "acme-prod".to_string(),
            target_id: "svc-payments".to_string(),
            claimed_all_clear: true,
            claimed_metrics,
        },
        ground_truth_metrics,
    )?;

    let query = SensorQuery::new(Some("acme-prod".to_string()), 16, 1_762_900_000_000);
    let drift_obs = drift_sensor.sample(&glass, &query)?;
    let tail_obs = tail_sensor.sample(&glass, &query)?;
    let recon_obs = recon_sensor.sample(&glass, &query)?;

    assert_eq!(drift_obs.len(), 1);
    assert!(tail_obs.len() >= 2);
    assert_eq!(recon_obs.len(), 1);

    // 2. Deterministic zero-ML outlier detectors: NumericOutlierDetector (Median/MAD + i128::MIN/MAX),
    //    CardinalityBurstDetector, and QuietHourActivityDetector.
    let mut numeric_detector = NumericOutlierDetector::new(16, 5, 35_000, 10)?;
    for sample in [100_i128, 102, 98, 101, 99, 103] {
        assert!(
            numeric_detector
                .observe("acme-prod", "svc-payments", sample)
                .is_none()
        );
    }
    let numeric_finding = numeric_detector
        .observe("acme-prod", "svc-payments", 10_000)
        .ok_or_else(|| ClouseauError::InvalidInput("expected numeric MAD spike".to_string()))?;
    assert_eq!(numeric_finding.kind, OutlierKind::NumericMadSpike);

    // Verify i128::MIN / i128::MAX arithmetic safety without panic or overflow.
    let mut extreme_detector = NumericOutlierDetector::new(8, 5, 35_000, 1)?;
    for sample in [
        i128::MIN,
        i128::MIN + 1,
        i128::MIN + 2,
        i128::MIN,
        i128::MIN + 1,
    ] {
        let _ = extreme_detector.observe("acme-prod", "svc-extreme", sample);
    }
    let extreme_finding = extreme_detector
        .observe("acme-prod", "svc-extreme", i128::MAX)
        .ok_or_else(|| {
            ClouseauError::InvalidInput(
                "expected i128::MAX outlier against i128::MIN baseline".to_string(),
            )
        })?;
    assert_eq!(extreme_finding.kind, OutlierKind::NumericMadSpike);
    assert_eq!(extreme_finding.observed_value, i128::MAX);

    let mut card_detector = CardinalityBurstDetector::new(16, 5, 25_000, 20)?;
    for count in [10_u64, 12, 11, 10, 12] {
        assert!(
            card_detector
                .observe("acme-prod", "svc-payments", count)
                .is_none()
        );
    }
    let card_finding = card_detector
        .observe("acme-prod", "svc-payments", 85)
        .ok_or_else(|| ClouseauError::InvalidInput("expected cardinality burst".to_string()))?;
    assert_eq!(card_finding.kind, OutlierKind::CardinalityBurst);

    let quiet_detector = QuietHourActivityDetector::new(23, 4, 2)?;
    assert!(quiet_detector.is_quiet_hour(23));
    assert!(quiet_detector.is_quiet_hour(2));
    assert!(!quiet_detector.is_quiet_hour(12));
    let quiet_finding = quiet_detector
        .observe_hour_utc("acme-prod", "svc-payments", 2, 19)?
        .ok_or_else(|| ClouseauError::InvalidInput("expected quiet-hour finding".to_string()))?;
    assert_eq!(quiet_finding.kind, OutlierKind::QuietHourActivity);

    // 3. BoundedClueGraph ingestion & hybrid chaos walk.
    let mut graph = BoundedClueGraph::new(ClueGraphConfig {
        max_nodes: 32,
        max_edges: 64,
        window_capacity_per_node: 12,
        ttl_ms: 3_600_000,
        per_actor_heat_cap_bps: 7_500,
        promotion_threshold_bps: 5_000,
    })?;

    let payments_key = ClueEntityKey::new("acme-prod", "svc-payments", "agent-7")?;
    let policy_key = ClueEntityKey::new("acme-prod", "policy.toml", "filesystem_watcher")?;

    for obs in drift_obs
        .iter()
        .chain(tail_obs.iter())
        .chain(recon_obs.iter())
    {
        let key = ClueEntityKey::new(&obs.tenant_id, &obs.target_id, &obs.actor_id)?;
        let clue = WeakClue::new(
            &obs.sensor_id,
            obs.observed_at_epoch_ms,
            obs.suggested_weight_bps,
        )?;
        let linked = if key == payments_key {
            Some(policy_key.clone())
        } else {
            None
        };
        let snap = graph.ingest_clue(key, clue, linked)?;
        assert_ne!(snap.verdict, ClouseauVerdict::BrassWhistleAndon);
    }

    for (idx, finding) in [&numeric_finding, &card_finding, &quiet_finding]
        .iter()
        .enumerate()
    {
        let clue = WeakClue::new(
            format!("outlier_{:?}_{idx}", finding.kind),
            1_762_900_001_000 + idx as u64,
            finding.suggested_weight_bps,
        )?;
        let snap = graph.ingest_clue(payments_key.clone(), clue, Some(policy_key.clone()))?;
        assert!(snap.node_risk_score_bps <= MAX_CLUE_RISK_BPS);
        assert_ne!(snap.verdict, ClouseauVerdict::BrassWhistleAndon);
    }

    let payments_window = graph
        .node_window(&payments_key)
        .ok_or_else(|| ClouseauError::InvalidInput("payments node missing".to_string()))?;
    assert_eq!(
        payments_window.clue_correlation_verdict(5_000),
        ClouseauVerdict::SuspiciousEyebrowRaise
    );

    let all_targets = vec![
        "svc-payments".to_string(),
        "policy.toml".to_string(),
        "svc-cold-archive".to_string(),
    ];
    let mut saw_pure_chaos = false;
    let mut saw_breadcrumb = false;
    for i in 0..200_u64 {
        let sel = graph
            .select_hybrid_chaos_target(deterministic_vrf_seed(i), &all_targets, 7_000)
            .ok_or_else(|| ClouseauError::InvalidInput("empty target list".to_string()))?;
        match sel.mode {
            HybridWalkMode::PureChaos => saw_pure_chaos = true,
            HybridWalkMode::BreadcrumbFollowUp => saw_breadcrumb = true,
        }
    }
    assert!(saw_pure_chaos);
    assert!(saw_breadcrumb);

    // 4. Engine stumble_and_inspect on the reconciliation candidate + clean candidate.
    let recon_candidate = recon_obs
        .into_iter()
        .find_map(|obs| obs.candidate)
        .ok_or_else(|| {
            ClouseauError::InvalidInput(
                "reconciliation sensor did not attach candidate".to_string(),
            )
        })?;
    let receipt_recon = engine.stumble_and_inspect(
        &[recon_candidate],
        1_762_900_010_000,
        Utc::now(),
        Uuid::new_v4(),
    )?;
    assert_eq!(
        receipt_recon.verdict,
        ClouseauVerdict::SuspiciousEyebrowRaise
    );
    assert_eq!(
        correlate_with_literal(receipt_recon.verdict, payments_window, 5_000),
        ClouseauVerdict::SuspiciousEyebrowRaise
    );

    let clean_candidate = ClouseauSpotCheckCandidate::minimal("svc-cold-archive", "acme-prod");
    let receipt_clean = engine.stumble_and_inspect(
        &[clean_candidate],
        1_762_900_020_000,
        Utc::now(),
        Uuid::new_v4(),
    )?;
    assert_eq!(receipt_clean.verdict, ClouseauVerdict::NothingToSeeHere);

    // 5. Durable JsonlFsyncWormStore persistence, reload, SharedIncidentSink emission,
    //    and ack_up_to / pending_unacked replay verification.
    let wal_path = tmp.path().join("clouseau-ledger.wal.jsonl");
    {
        let store = JsonlFsyncWormStore::new(&wal_path);
        store.append(&receipt_recon)?;
        store.append(&receipt_clean)?;
        assert!(store.verify_stored_chain()?);
        assert_eq!(store.acked_watermark()?, 0);
        assert_eq!(store.pending_unacked()?.len(), 2);
    }

    // Reopen store after drop to prove on-disk persistence and replay.
    let reloaded_store = JsonlFsyncWormStore::new(&wal_path);
    assert!(reloaded_store.verify_stored_chain()?);
    let loaded_all = reloaded_store.load_all()?;
    assert_eq!(loaded_all.len(), 2);
    assert_eq!(loaded_all[0].sequence_no, receipt_recon.sequence_no);
    assert_eq!(loaded_all[1].sequence_no, receipt_clean.sequence_no);

    let incident_sink = InMemorySharedIncidentSink::new();
    let pending_before_ack = reloaded_store.pending_unacked()?;
    assert_eq!(pending_before_ack.len(), 2);

    // Emit the first receipt to the SharedIncidentSink and advance the monotonic watermark.
    let first_receipt = &pending_before_ack[0];
    let envelope =
        SharedIncidentEnvelope::from_receipt(first_receipt, Uuid::new_v4()).ok_or_else(|| {
            ClouseauError::InvalidInput(
                "expected SharedIncidentEnvelope for SuspiciousEyebrowRaise".to_string(),
            )
        })?;
    assert_eq!(envelope.severity, AlertSeverity::S2Operational);
    incident_sink.emit_incident(&envelope)?;
    assert_eq!(incident_sink.incidents()?.len(), 1);

    reloaded_store.ack_up_to(first_receipt.sequence_no)?;
    assert_eq!(reloaded_store.acked_watermark()?, first_receipt.sequence_no);

    // Watermark must be monotonic (cannot regress to 0).
    reloaded_store.ack_up_to(0)?;
    assert_eq!(reloaded_store.acked_watermark()?, first_receipt.sequence_no);

    // Reopen again and verify only unacked receipts remain for replay.
    let reloaded_after_ack = JsonlFsyncWormStore::new(&wal_path);
    assert_eq!(
        reloaded_after_ack.acked_watermark()?,
        first_receipt.sequence_no
    );
    let pending_after_ack = reloaded_after_ack.pending_unacked()?;
    assert_eq!(pending_after_ack.len(), 1);
    assert_eq!(pending_after_ack[0].sequence_no, receipt_clean.sequence_no);

    Ok(())
}

#[test]
fn lean4_conformance_invariants_hold_under_stress() -> Result<(), ClouseauError> {
    // 1. BoundedClueWindow capacity bound across 500 pushes & capped_risk_score <= 10_000.
    let mut window = BoundedClueWindow::new(16)?;
    for i in 0..500_u64 {
        let weight = ((i % 7) as u16 + 1) * 1_200;
        let clue = WeakClue::new(format!("clue-{i}"), 1_762_900_000_000 + i, weight)?;
        window.push(clue);
        assert!(window.len() <= window.max_capacity());
        assert!(window.capped_risk_score() <= MAX_CLUE_RISK_BPS);
    }
    assert_eq!(window.len(), 16);
    assert_eq!(window.capped_risk_score(), MAX_CLUE_RISK_BPS);

    // 2. clue_correlation_verdict never returns BrassWhistleAndon, and
    //    correlate_with_literal never downgrades BrassWhistleAndon.
    for threshold in [0_u16, 1, 2_500, 5_000, 9_999, MAX_CLUE_RISK_BPS] {
        let clue_verdict = window.clue_correlation_verdict(threshold);
        assert_ne!(clue_verdict, ClouseauVerdict::BrassWhistleAndon);

        assert_eq!(
            correlate_with_literal(ClouseauVerdict::BrassWhistleAndon, &window, threshold),
            ClouseauVerdict::BrassWhistleAndon
        );
        assert_ne!(
            correlate_with_literal(ClouseauVerdict::NothingToSeeHere, &window, threshold),
            ClouseauVerdict::BrassWhistleAndon
        );
        assert_ne!(
            correlate_with_literal(ClouseauVerdict::SuspiciousEyebrowRaise, &window, threshold),
            ClouseauVerdict::BrassWhistleAndon
        );
    }

    // Empty window must also never downgrade BrassWhistleAndon or SuspiciousEyebrowRaise.
    let empty_window = BoundedClueWindow::new(8)?;
    assert_eq!(
        correlate_with_literal(ClouseauVerdict::BrassWhistleAndon, &empty_window, 5_000),
        ClouseauVerdict::BrassWhistleAndon
    );
    assert_eq!(
        correlate_with_literal(
            ClouseauVerdict::SuspiciousEyebrowRaise,
            &empty_window,
            5_000
        ),
        ClouseauVerdict::SuspiciousEyebrowRaise
    );

    // 3. select_hybrid_chaos_target respects >= 70% pure chaos floor over 1,000 VRF seeds
    //    even when hot nodes exist and caller asks for a much lower floor (1_000 bps = 10%).
    let mut graph = BoundedClueGraph::with_default_config();
    let hot_key = ClueEntityKey::new("acme-prod", "hot-target", "actor-hot")?;
    graph.ingest_clue(
        hot_key,
        WeakClue::new("hot_signal", 1_762_900_000_000, 9_500)?,
        None,
    )?;

    let targets = vec![
        "hot-target".to_string(),
        "cold-1".to_string(),
        "cold-2".to_string(),
        "cold-3".to_string(),
    ];

    let mut pure_chaos_count = 0usize;
    let mut breadcrumb_count = 0usize;
    for i in 0..1_000_u64 {
        let sel = graph
            .select_hybrid_chaos_target(deterministic_vrf_seed(i + 10_000), &targets, 1_000)
            .ok_or_else(|| ClouseauError::InvalidInput("expected selection".to_string()))?;
        assert_eq!(sel.effective_chaos_floor_bps, MIN_UNGUIDED_CHAOS_FLOOR_BPS);
        match sel.mode {
            HybridWalkMode::PureChaos => pure_chaos_count += 1,
            HybridWalkMode::BreadcrumbFollowUp => breadcrumb_count += 1,
        }
    }
    assert_eq!(pure_chaos_count + breadcrumb_count, 1_000);
    // Expected ~700 pure chaos draws (70%); allow standard statistical variance while verifying
    // the 70% floor is clearly enforced over the requested 10% floor.
    assert!(
        pure_chaos_count >= 650,
        "expected >= 650 pure chaos draws out of 1000 (70% floor), got {pure_chaos_count}"
    );
    assert!(
        breadcrumb_count > 0 && breadcrumb_count <= 350,
        "expected bounded breadcrumb follow-ups (<= 30% nominal), got {breadcrumb_count}"
    );

    Ok(())
}

#[test]
fn anti_distraction_heat_cap_and_wal_tamper_detection() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Anti-distraction: per_actor_heat_cap_bps prevents one noisy actor from saturating graph heat.
    let mut graph = BoundedClueGraph::new(ClueGraphConfig {
        max_nodes: 64,
        max_edges: 64,
        window_capacity_per_node: 8,
        ttl_ms: 3_600_000,
        per_actor_heat_cap_bps: 3_000,
        promotion_threshold_bps: 5_000,
    })?;

    let mut last_noisy_capped = false;
    for i in 0..10_u64 {
        let key = ClueEntityKey::new("acme-prod", format!("decoy-target-{i}"), "noisy-actor")?;
        let snap = graph.ingest_clue(
            key,
            WeakClue::new("decoy_flood", 1_762_900_000_000 + i, 9_000)?,
            None,
        )?;
        assert!(snap.actor_effective_heat_bps <= 3_000);
        last_noisy_capped = snap.actor_heat_capped;
    }
    assert!(last_noisy_capped);
    assert_eq!(graph.effective_actor_heat_bps("noisy-actor"), 3_000);

    // A second quiet actor with a single 3_000 bps clue gets the same effective budget (3_000 bps)
    // rather than being drowned out by the noisy actor's 90_000 raw bps.
    let real_key = ClueEntityKey::new("acme-prod", "real-target", "stealth-actor")?;
    let real_snap = graph.ingest_clue(
        real_key,
        WeakClue::new("subtle_anomaly", 1_762_900_000_100, 3_000)?,
        None,
    )?;
    assert!(!real_snap.actor_heat_capped);
    assert_eq!(graph.effective_actor_heat_bps("stealth-actor"), 3_000);
    assert_eq!(graph.effective_target_heat_bps("real-target"), 3_000);

    let total_decoy_heat: u32 = (0..10_u64)
        .map(|i| graph.effective_target_heat_bps(&format!("decoy-target-{i}")))
        .sum();
    assert!(total_decoy_heat <= 3_000);

    // 2. Durability tamper check: modifying a single byte in JsonlFsyncWormStore's WAL file
    //    causes verify_stored_chain() == false.
    let tmp = TempDirGuard::new("clouseau-phase2-tamper")?;
    let wal_path = tmp.path().join("tamper-test.wal.jsonl");
    let store = JsonlFsyncWormStore::new(&wal_path);

    let mut engine = InspectorClouseauEngine::from_master_secret(
        b"clouseau-phase2-wal-tamper-master-secret-2026",
    )?;
    let receipt = engine.stumble_and_inspect(
        &[ClouseauSpotCheckCandidate::minimal(
            "ledger-target-alpha",
            "acme-prod",
        )],
        1_762_900_100_000,
        Utc::now(),
        Uuid::new_v4(),
    )?;
    store.append(&receipt)?;
    assert!(store.verify_stored_chain()?);

    // Flip one byte in the stored JSON string (`ledger-target-alpha` -> `ledger-target-blpha`)
    // so the WAL remains valid JSONL but fails cryptographic hash-chain verification.
    let mut wal_bytes = fs::read(&wal_path)?;
    let needle = b"ledger-target-alpha";
    let pos = wal_bytes
        .windows(needle.len())
        .position(|w| w == needle)
        .ok_or_else(|| ClouseauError::InvalidInput("target_id not found in WAL".to_string()))?;
    wal_bytes[pos + "ledger-target-".len()] = b'b';
    fs::write(&wal_path, &wal_bytes)?;

    assert!(!store.verify_stored_chain()?);

    Ok(())
}
