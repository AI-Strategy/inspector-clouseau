#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Phase 2 Hardening & Coverage Expansion (`sensor`, `storage`, `outliers`, `ledger`, `lib`, `patrol`).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use chrono::Utc;
use inspector_clouseau::{
    CardinalityBurstDetector, ClouseauMagnifyingGlass, ClouseauSpotCheckCandidate, ClueSensor,
    CoreSecurityClaim, CoreSecurityReconciliationSensor, FileHashDriftSensor, InMemoryWormStore,
    InspectorClouseauEngine, JsonlAuditTailSensor, JsonlFsyncWormStore, NumericOutlierDetector,
    QuietHourActivityDetector, SensorQuery, TelemetryRedactionPolicy, WormLedgerStore,
    ledger::ClouseauCaseLedger,
};
use uuid::Uuid;

const SECRET: &[u8] = b"phase2-hardening-test-master-secret-2026-abc";

fn temp_path(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("clouseau_p2_{tag}_{}", Uuid::new_v4()))
}

#[test]
fn sensor_file_hash_drift_validation_bounds_and_edge_cases() {
    let glass = ClouseauMagnifyingGlass::issue_read_only();
    let dir = temp_path("fhd_dir");
    fs::create_dir_all(&dir).unwrap();
    let file_path = dir.join("watched.txt");
    fs::write(&file_path, "hello world").unwrap();

    // Constructor validation errors.
    assert!(FileHashDriftSensor::new(" ", "t1", BTreeMap::new()).is_err());
    assert!(FileHashDriftSensor::new("s1", " ", BTreeMap::new()).is_err());
    assert!(
        FileHashDriftSensor::new(
            "s1",
            "t1",
            BTreeMap::from([(file_path.clone(), "not-64-hex".to_string())])
        )
        .is_err()
    );

    let zero_hex = "0".repeat(64);
    let sensor = FileHashDriftSensor::new(
        "s-file",
        "tenant-a",
        BTreeMap::from([
            (file_path.clone(), zero_hex.clone()),
            (dir.clone(), zero_hex.clone()),
        ]),
    )
    .unwrap();
    assert_eq!(sensor.sensor_id(), "s-file");
    assert_eq!(sensor.expected_sha256().len(), 2);

    // Invalid max_file_bytes rejected (0 and > MAX).
    assert!(sensor.clone().with_max_file_bytes(0).is_err());
    assert!(
        sensor
            .clone()
            .with_max_file_bytes(1024 * 1024 * 1024)
            .is_err()
    );

    // Tight max_file_bytes (4 bytes) triggers size-exceeded finding on 11-byte file + non-regular
    // file finding on directory.
    let tight = sensor.clone().with_max_file_bytes(4).unwrap();
    let obs = tight
        .sample(&glass, &SensorQuery::new(None, 10, 1_000))
        .unwrap();
    assert_eq!(obs.len(), 2);

    // max_observations = 1 truncates output; tenant mismatch returns empty.
    let capped = tight
        .sample(&glass, &SensorQuery::new(Some("tenant-a".into()), 1, 1_000))
        .unwrap();
    assert_eq!(capped.len(), 1);
    let wrong_tenant = tight
        .sample(
            &glass,
            &SensorQuery::new(Some("tenant-b".into()), 10, 1_000),
        )
        .unwrap();
    assert!(wrong_tenant.is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sensor_jsonl_audit_tail_validation_seek_markers_and_errors() {
    let glass = ClouseauMagnifyingGlass::issue_read_only();
    let dir = temp_path("tail_dir");
    fs::create_dir_all(&dir).unwrap();
    let log_path = dir.join("audit.jsonl");

    // Constructor & builder validation.
    assert!(JsonlAuditTailSensor::new("", "t1", log_path.clone()).is_err());
    assert!(JsonlAuditTailSensor::new("s1", " ", log_path.clone()).is_err());
    let base = JsonlAuditTailSensor::new("s-tail", "tenant-a", log_path.clone()).unwrap();
    assert_eq!(base.sensor_id(), "s-tail");
    assert!(base.clone().with_max_tail_bytes(0).is_err());
    assert!(
        base.clone()
            .with_max_tail_bytes(1024 * 1024 * 1024)
            .is_err()
    );

    // Directory path as log_path emits unreadable/non-file observation.
    let dir_sensor = JsonlAuditTailSensor::new("s-dir", "tenant-a", dir.clone()).unwrap();
    let dir_obs = dir_sensor
        .sample(&glass, &SensorQuery::new(None, 10, 1_000))
        .unwrap();
    assert!(!dir_obs.is_empty());

    // Write a log larger than max_tail_bytes so SeekFrom::End(-offset) is exercised, with
    // boolean anomaly flag, severity=critical, and custom marker.
    let padding = format!("{{\"msg\":\"{}\"}}\n", "a".repeat(200));
    let content = format!(
        "{padding}{{\"tampered\":true,\"actor\":\"bot1\"}}\n{{\"severity\":\"critical\",\"msg\":\"boom\"}}\n{{\"note\":\"custom_red_flag\"}}\n"
    );
    fs::write(&log_path, content).unwrap();

    let tail_sensor = base
        .with_max_tail_bytes(180)
        .unwrap()
        .with_suspicious_markers(vec!["custom_red_flag".into(), "  ".into()]);
    let obs = tail_sensor
        .sample(
            &glass,
            &SensorQuery::new(Some("tenant-a".into()), 10, 2_000),
        )
        .unwrap();
    assert!(!obs.is_empty());

    // Tenant mismatch returns empty.
    let none_obs = tail_sensor
        .sample(&glass, &SensorQuery::new(Some("other".into()), 10, 2_000))
        .unwrap();
    assert!(none_obs.is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sensor_core_security_reconciliation_validation_tolerance_and_missing_fields() {
    let glass = ClouseauMagnifyingGlass::issue_read_only();
    let claim = CoreSecurityClaim {
        tenant_id: "t-rec".into(),
        target_id: "job-rec".into(),
        claimed_all_clear: true,
        claimed_metrics: BTreeMap::from([("total_cents".into(), 105)]),
    };
    let truth = BTreeMap::from([("total_cents".into(), 100), ("missing_metric".into(), 50)]);

    // Validation errors.
    assert!(CoreSecurityReconciliationSensor::new(" ", claim.clone(), truth.clone()).is_err());
    let mut bad_claim = claim.clone();
    bad_claim.tenant_id = " ".into();
    assert!(CoreSecurityReconciliationSensor::new("s1", bad_claim, truth.clone()).is_err());

    let sensor = CoreSecurityReconciliationSensor::new("s-rec", claim, truth).unwrap();
    assert_eq!(sensor.sensor_id(), "s-rec");
    assert_eq!(sensor.claim().target_id, "job-rec");
    assert_eq!(sensor.ground_truth_metrics().len(), 2);
    assert!(sensor.clone().with_numeric_tolerance(-1).is_err());

    // With tolerance 10, total_cents (105 vs 100) passes, but missing_metric still triggers!
    let tol_sensor = sensor.with_numeric_tolerance(10).unwrap();
    let obs = tol_sensor
        .sample(&glass, &SensorQuery::new(Some("t-rec".into()), 5, 1_000))
        .unwrap();
    assert_eq!(obs.len(), 1);

    // Tenant mismatch / max_observations=0 returns empty.
    assert!(
        tol_sensor
            .sample(&glass, &SensorQuery::new(Some("other".into()), 5, 1_000))
            .unwrap()
            .is_empty()
    );
    assert!(
        tol_sensor
            .sample(&glass, &SensorQuery::new(Some("t-rec".into()), 0, 1_000))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn storage_jsonl_and_in_memory_store_custom_ack_paths_and_corruption_errors() {
    let dir = temp_path("worm_store");
    fs::create_dir_all(&dir).unwrap();
    let wal_path = dir.join("nested").join("receipts.jsonl");
    let ack_path = dir.join("nested").join("custom.ack");

    let store = JsonlFsyncWormStore::with_ack_path(&wal_path, &ack_path);
    assert_eq!(store.wal_path(), wal_path.as_path());
    assert_eq!(store.ack_path(), ack_path.as_path());

    // Append receipt, then inject a blank line into WAL (must be skipped cleanly on load).
    let mut engine = InspectorClouseauEngine::from_master_secret(SECRET).unwrap();
    let cand = ClouseauSpotCheckCandidate::minimal("job-st", "t-st");
    let r1 = engine
        .stumble_and_inspect(&[cand], 1_000, Utc::now(), Uuid::new_v4())
        .unwrap();
    store.append(&r1).unwrap();
    fs::write(
        &wal_path,
        format!("{}\n\n", fs::read_to_string(&wal_path).unwrap()),
    )
    .unwrap();
    assert_eq!(store.load_all().unwrap().len(), 1);
    store.ack_up_to(r1.sequence_no).unwrap();
    assert_eq!(store.acked_watermark().unwrap(), r1.sequence_no);

    // Corrupted ack watermark file must fail closed.
    fs::write(&ack_path, "not-a-number").unwrap();
    assert!(store.acked_watermark().is_err());

    // WAL path pointing to a directory must fail cleanly.
    let dir_store = JsonlFsyncWormStore::with_ack_path(&dir, &dir);
    assert!(dir_store.load_all().is_err());
    assert!(dir_store.acked_watermark().is_err());

    // InMemoryWormStore::default() sanity check.
    let mem = InMemoryWormStore::default();
    assert!(mem.load_all().unwrap().is_empty());
    mem.append(&r1).unwrap();
    assert_eq!(mem.pending_unacked().unwrap().len(), 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn outliers_constructors_defaults_eviction_and_normal_quiet_window() {
    // NumericOutlierDetector constructor validation & Default.
    assert!(NumericOutlierDetector::new(10, 2, 30_000, 1).is_err());
    assert!(NumericOutlierDetector::new(4, 5, 30_000, 1).is_err());
    assert!(NumericOutlierDetector::new(10, 5, 0, 1).is_err());

    let mut num = NumericOutlierDetector::default();
    assert_eq!(num.window_len(), 0);
    assert!(num.baseline_stats().is_none());

    // Fill past max_window (64) to exercise pop_front eviction and zero-MAD delta==0 branch.
    for _ in 0..70 {
        let _ = num.observe("t1", "m1", 100);
    }
    assert_eq!(num.window_len(), 64);
    assert!(num.evaluate("t1", "m1", 100).is_none());

    // CardinalityBurstDetector constructor validation, Default & eviction.
    assert!(CardinalityBurstDetector::new(10, 0, 20_000, 5).is_err());
    assert!(CardinalityBurstDetector::new(3, 5, 20_000, 5).is_err());
    assert!(CardinalityBurstDetector::new(10, 5, 10_000, 5).is_err());

    let mut card = CardinalityBurstDetector::default();
    assert_eq!(card.window_len(), 0);
    for _ in 0..40 {
        let _ = card.observe("t1", "domains", 3);
    }
    assert_eq!(card.window_len(), 32);
    // Below floor returns None.
    assert!(card.evaluate("t1", "domains", 2).is_none());

    // QuietHourActivityDetector: invalid hours, normal (non-wrap) window, and observe_epoch_ms.
    assert!(QuietHourActivityDetector::new(24, 5, 1).is_err());
    assert!(QuietHourActivityDetector::new(1, 24, 1).is_err());
    let quiet = QuietHourActivityDetector::new(2, 6, 1).unwrap();
    assert!(quiet.is_quiet_hour(3));
    assert!(!quiet.is_quiet_hour(12));
    assert!(
        quiet
            .observe_hour_utc("t1", "job", 12, 5)
            .unwrap()
            .is_none()
    );
    // 03:00 UTC epoch ms (3 * 3600 * 1000) triggers quiet hour finding.
    let finding = quiet.observe_epoch_ms("t1", "job", 3 * 3_600 * 1_000, 5);
    assert!(finding.is_some());
}

#[test]
fn ledger_retention_bounds_engine_accessors_and_signed_receipts() {
    let mut ledger = ClouseauCaseLedger::default();
    ledger.set_max_retained_entries(Some(2));
    assert!(!ledger.archived_anchor_hash().is_empty());

    let bounded = ClouseauCaseLedger::with_max_retained_entries(1);
    assert_eq!(bounded.total_stumbles(), 0);

    let mut engine = InspectorClouseauEngine::from_master_secret(SECRET).unwrap();
    assert!(engine.magnifying_glass().fault_injection_disabled());
    assert!(engine.magnifying_glass().persuasion_reasoning_blinded());
    assert_eq!(engine.canary_vault().active_count(), 0);
    let _ = engine.verifier_mut();
    engine.set_max_retained_ledger_entries(Some(5));

    #[cfg(feature = "signed-receipts")]
    {
        use inspector_clouseau::ReceiptSigningKey;
        let mut seed = [0u8; 32];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(3);
        }
        let sk = ReceiptSigningKey::from_bytes(seed).unwrap();
        let vk = sk.verifying_key();
        engine.set_receipt_signing_key(sk);

        let cand = ClouseauSpotCheckCandidate::minimal("job-sig", "t-sig");
        let mut receipt = engine
            .stumble_and_inspect(&[cand], 1_000, Utc::now(), Uuid::new_v4())
            .unwrap();
        assert!(receipt.verify_signature(&vk).unwrap());

        // Tampering invalidates verify_signature cleanly.
        receipt.target_id = "tampered".into();
        assert!(!receipt.verify_signature(&vk).unwrap());
    }

    // Exercise all TelemetryRedactionPolicy variants via operational_view.
    let cand2 = ClouseauSpotCheckCandidate::minimal("job-view", "t-view");
    let r2 = engine
        .stumble_and_inspect(&[cand2], 2_000, Utc::now(), Uuid::new_v4())
        .unwrap();
    for policy in [
        TelemetryRedactionPolicy::Stealth,
        TelemetryRedactionPolicy::RedactedOperational,
        TelemetryRedactionPolicy::DebugLocalOnly,
    ] {
        engine.set_redaction_policy(policy);
        assert_eq!(engine.redaction_policy(), policy);
        let _view = engine.operational_view(&r2);
    }
    let _cp = engine.checkpoint().unwrap();
}

#[cfg(feature = "async-patrol")]
#[tokio::test(start_paused = true)]
async fn patrol_spawn_handles_empty_and_active_ticks_and_graceful_shutdown() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::sync::RwLock;

    use inspector_clouseau::{LowVolumePatrolConfig, spawn_low_volume_patrol};

    let engine = Arc::new(RwLock::new(
        InspectorClouseauEngine::from_master_secret(SECRET).unwrap(),
    ));
    let config = LowVolumePatrolConfig {
        base_delay_ms: 1_000,
        vrf_jitter_multiplier: 1,
        schedule_policy: None,
        burst_double_tap: None,
    };

    let seen = Arc::new(AtomicUsize::new(0));
    let seen_cb = Arc::clone(&seen);
    let handle = spawn_low_volume_patrol(
        engine,
        config,
        |tick| {
            if tick == 1 {
                // First tick returns empty pool to exercise empty-pool skip branch.
                Vec::new()
            } else {
                vec![ClouseauSpotCheckCandidate::minimal("patrol-job", "t-pat")]
            }
        },
        move |_receipt, _plan| {
            seen_cb.fetch_add(1, Ordering::SeqCst);
        },
    );

    for _ in 0..6 {
        tokio::time::advance(std::time::Duration::from_secs(120)).await;
        tokio::task::yield_now().await;
    }
    handle.shutdown().await;
    assert!(seen.load(Ordering::SeqCst) >= 1);
}

#[test]
fn ledger_chain_verification_negative_paths_and_merkle_eviction() {
    use inspector_clouseau::{
        CLOUSEAU_GENESIS_CHAIN_HASH, verify_receipt_chain, verify_receipt_chain_from_anchor,
    };

    // Empty chain verifies cleanly.
    assert!(verify_receipt_chain(&[]));
    assert!(verify_receipt_chain_from_anchor(
        &[],
        CLOUSEAU_GENESIS_CHAIN_HASH,
        0
    ));

    let mut engine = InspectorClouseauEngine::from_master_secret(SECRET).unwrap();
    let r1 = engine
        .stumble_and_inspect(
            &[ClouseauSpotCheckCandidate::minimal("j1", "t1")],
            1_000,
            Utc::now(),
            Uuid::new_v4(),
        )
        .unwrap();
    let r2 = engine
        .stumble_and_inspect(
            &[ClouseauSpotCheckCandidate::minimal("j2", "t1")],
            2_000,
            Utc::now(),
            Uuid::new_v4(),
        )
        .unwrap();
    assert!(verify_receipt_chain(&[r1.clone(), r2.clone()]));

    // Wrong anchor rejected.
    assert!(!verify_receipt_chain_from_anchor(
        std::slice::from_ref(&r1),
        &"f".repeat(64),
        0
    ));

    // Sequence gap rejected.
    let mut bad_seq = r2.clone();
    bad_seq.sequence_no = 99;
    assert!(!verify_receipt_chain(&[r1.clone(), bad_seq]));

    // Broken prev hash rejected.
    let mut bad_prev = r2.clone();
    bad_prev.previous_receipt_hash_sha256 = "0".repeat(64);
    assert!(!verify_receipt_chain(&[r1.clone(), bad_prev]));

    // Tampered BLAKE3 digest rejected.
    let mut bad_b3 = r1.clone();
    bad_b3.receipt_hash_blake3 = "0".repeat(64);
    assert!(!bad_b3.verify_integrity());
    assert!(!verify_receipt_chain(&[bad_b3]));

    // Bounded ledger eviction preserves verify_full_chain & Merkle proofs.
    let mut bounded_engine = InspectorClouseauEngine::from_master_secret(SECRET).unwrap();
    bounded_engine.set_max_retained_ledger_entries(Some(1));
    for i in 0..3u64 {
        let cand = ClouseauSpotCheckCandidate::minimal(format!("b-{i}"), "t-b");
        let _ = bounded_engine
            .stumble_and_inspect(&[cand], 1_000 + i * 100, Utc::now(), Uuid::new_v4())
            .unwrap();
    }
    let ledger = bounded_engine.ledger();
    assert_eq!(ledger.entries().len(), 1);
    assert_eq!(ledger.total_stumbles(), 3);
    assert!(ledger.verify_full_chain());
    assert!(!ledger.head_hash_sha256().is_empty());

    #[cfg(feature = "signed-receipts")]
    {
        let _cp = ledger.merkle_checkpoint(Utc::now(), None);
        assert!(ledger.merkle_inclusion_proof(0).is_ok());
        assert!(ledger.merkle_consistency_proof(1).is_ok());
    }

    // Storage verify_stored_chain & monotonic ack no-regression.
    let mem = InMemoryWormStore::new();
    mem.append(&r1).unwrap();
    mem.append(&r2).unwrap();
    assert!(mem.verify_stored_chain().unwrap());
    mem.ack_up_to(2).unwrap();
    mem.ack_up_to(1).unwrap(); // must not regress
    assert_eq!(mem.acked_watermark().unwrap(), 2);
    assert!(mem.pending_unacked().unwrap().is_empty());
}

#[cfg(feature = "sealed-reporting")]
#[test]
fn envelope_chain_verifier_catches_replay_wrong_frame_size_and_bad_liveness() {
    use inspector_clouseau::{
        EnvelopeAuthScheme, EnvelopeChainVerifier, EnvelopeSealer, SealedFrameSize,
        SecurityAdminUnsealKey, WitnessAuthKey, WitnessLivenessContract, WitnessVerdict,
        WitnessVerifyKey,
    };

    let sk = SecurityAdminUnsealKey::generate().unwrap();
    let pk = sk.public_key().unwrap();
    let auth = WitnessAuthKey::from_master_secret(SECRET).unwrap();

    let mut sealer = EnvelopeSealer::new(
        pk,
        SealedFrameSize::Bytes4096,
        EnvelopeAuthScheme::WitnessHmacSha256(auth),
    );
    let t0 = 1_762_876_800_000u64;
    let e1 = sealer
        .seal(&EnvelopeSealer::generate_chaff_payload(), t0)
        .unwrap();

    // Wrong expected frame size (8192 vs 4096) rejected.
    let mut wrong_size_verifier = EnvelopeChainVerifier::new(
        SealedFrameSize::Bytes8192,
        WitnessLivenessContract::default(),
        WitnessVerifyKey::WitnessHmacSha256(WitnessAuthKey::from_master_secret(SECRET).unwrap()),
    );
    assert!(!matches!(
        wrong_size_verifier.verify_envelope(&e1, t0 + 100),
        WitnessVerdict::Healthy
    ));

    // Duplicate sequence replay rejected.
    let mut replay_verifier = EnvelopeChainVerifier::new(
        SealedFrameSize::Bytes4096,
        WitnessLivenessContract::default(),
        WitnessVerifyKey::WitnessHmacSha256(WitnessAuthKey::from_master_secret(SECRET).unwrap()),
    );
    assert!(matches!(
        replay_verifier.verify_envelope(&e1, t0 + 100),
        WitnessVerdict::Healthy
    ));
    assert!(!matches!(
        replay_verifier.verify_envelope(&e1, t0 + 200),
        WitnessVerdict::Healthy
    ));
}
