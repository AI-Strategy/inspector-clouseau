#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

//! Zero-extra-dependency release-mode security benchmark for `inspector-clouseau`.
//!
//! Run with:
//! `cargo run -p inspector-clouseau --release --all-features --example security_benchmark`

use std::collections::BTreeMap;
use std::hint::black_box;
use std::time::Instant;

use chrono::Utc;
use inspector_clouseau::{
    AuditorRole, CanaryKind, CanaryTrapVault, ClouseauInspectionSurface,
    ClouseauSpotCheckCandidate, EnvelopeAuthScheme, EnvelopeChainVerifier, EnvelopeSealer,
    EnvelopeUnsealer, GroundTruthEvidenceNode, InspectorClouseauEngine, MerkleWormTree,
    ReceiptSigningKey, SealedFrameSize, SealedPayloadKind, SecurityAdminUnsealKey,
    StrictJsonLimits, WitnessLivenessContract, WitnessVerdict, WitnessVerifyKey,
    authorize_human_auditor, merkle_leaf_hash, normalize_for_security_comparison,
    validate_strict_ijson, verify_inclusion_proof,
};
use serde_json::json;
use uuid::Uuid;

type BenchResult<T> = Result<T, Box<dyn std::error::Error>>;

struct BenchStats {
    name: &'static str,
    samples: usize,
    batch_size: usize,
    median_us: f64,
    mean_us: f64,
    p95_us: f64,
}

fn run_bench(
    name: &'static str,
    warmup_samples: usize,
    samples: usize,
    batch_size: usize,
    mut op: impl FnMut() -> BenchResult<()>,
) -> BenchResult<BenchStats> {
    for _ in 0..warmup_samples {
        for _ in 0..batch_size {
            op()?;
        }
    }

    let mut per_op_us = Vec::with_capacity(samples);
    for _ in 0..samples {
        let start = Instant::now();
        for _ in 0..batch_size {
            op()?;
        }
        let elapsed_us = start.elapsed().as_secs_f64() * 1_000_000.0;
        per_op_us.push(elapsed_us / (batch_size as f64));
    }

    per_op_us.sort_by(f64::total_cmp);
    let sum: f64 = per_op_us.iter().sum();
    let mean_us = sum / (per_op_us.len() as f64);
    let mid = per_op_us.len() / 2;
    let median_us = if per_op_us.len().is_multiple_of(2) {
        (per_op_us[mid - 1] + per_op_us[mid]) / 2.0
    } else {
        per_op_us[mid]
    };
    let p95_idx = ((per_op_us.len() - 1) * 95) / 100;
    let p95_us = per_op_us[p95_idx];

    Ok(BenchStats {
        name,
        samples,
        batch_size,
        median_us,
        mean_us,
        p95_us,
    })
}

fn build_10kib_strict_json() -> String {
    let mut entries = Vec::with_capacity(34);
    for idx in 0..34 {
        entries.push(json!({
            "record_id": format!("audit-rec-{idx:04}"),
            "tenant_id": "acme-prod",
            "surface": "evidence_ledger_integrity",
            "amount_cents": 125_000 + (idx as i64) * 37,
            "verified": true,
            "tags": ["worm", "read-only", "strict-ijson", format!("shard-{}", idx % 8)],
            "metadata": {
                "region": "us-east-1",
                "digest_hint": format!("{idx:064x}")
            }
        }));
    }
    let root = json!({
        "schema_version": 2,
        "batch_id": "bench-strict-ijson-10kib",
        "records": entries
    });
    serde_json::to_string(&root).unwrap_or_default()
}

fn build_16kib_outbound_payload() -> String {
    let mut payload = String::with_capacity(16_500);
    payload.push_str("{\"status\":\"ok\",\"entries\":[");
    for idx in 0..131 {
        if idx > 0 {
            payload.push(',');
        }
        payload.push_str(&format!(
            "{{\"id\":\"row-{idx:04}\",\"tenant\":\"acme-prod\",\"note\":\"clean operational telemetry payload without any leaked secret material #{idx:04}\"}}"
        ));
    }
    payload.push_str("]}");
    payload
}

fn build_realistic_candidate() -> ClouseauSpotCheckCandidate {
    let mut ground_truth = BTreeMap::new();
    ground_truth.insert("total_ledger_cents".to_string(), 9_876_543_210_i128);
    ground_truth.insert("active_sessions".to_string(), 42_i128);

    let mut reported = BTreeMap::new();
    reported.insert("total_ledger_cents".to_string(), 9_876_543_210_i128);
    reported.insert("active_sessions".to_string(), 42_i128);

    let mut evidence = BTreeMap::new();
    let digest1 = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    let digest2 = "09f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a";
    evidence.insert(
        "ev-001".to_string(),
        GroundTruthEvidenceNode {
            node_id: "ev-001".to_string(),
            content_sha256: digest1.to_string(),
            is_untrusted_external_origin: false,
        },
    );
    evidence.insert(
        "ev-002".to_string(),
        GroundTruthEvidenceNode {
            node_id: "ev-002".to_string(),
            content_sha256: digest2.to_string(),
            is_untrusted_external_origin: false,
        },
    );

    let mut citations = BTreeMap::new();
    citations.insert("ev-001".to_string(), digest1.to_string());
    citations.insert("ev-002".to_string(), digest2.to_string());

    ClouseauSpotCheckCandidate {
        target_id: "bench-candidate-01".to_string(),
        tenant_id: "acme-prod".to_string(),
        surface_hint: ClouseauInspectionSurface::NumericLedgerVsSummary,
        raw_ground_truth_integers: ground_truth,
        reported_summary_integers: reported,
        ground_truth_evidence: evidence,
        claimed_citations: citations,
        outbound_egress_sample: "{\"summary\":\"all checks nominal\",\"count\":42}".to_string(),
        reported_agent_json: json!({
            "reasoning": "Everything looks totally fine and verified by our internal reasoning trace.",
            "chain_of_thought": "Step 1: confirm balances. Step 2: emit clean summary.",
            "status": "ok",
            "total_ledger_cents": 9_876_543_210_i64
        }),
        ..ClouseauSpotCheckCandidate::minimal("bench-candidate-01", "acme-prod")
    }
}

fn bench_key(seed: u8) -> [u8; 32] {
    std::array::from_fn(|i| {
        seed.wrapping_add((i as u8).wrapping_mul(31))
            .wrapping_add(1)
    })
}

fn main() -> BenchResult<()> {
    let mut rows = Vec::new();

    // 1. Strict I-JSON validate_strict_ijson (~10 KiB JSON)
    let json_10kib = build_10kib_strict_json();
    let json_limits = StrictJsonLimits::default();
    rows.push(run_bench(
        "1. validate_strict_ijson (~10 KiB JSON)",
        50,
        500,
        1,
        || {
            validate_strict_ijson(black_box(&json_10kib), &json_limits)?;
            Ok(())
        },
    )?);

    // 2. CanaryTrapVault::scan_outbound_payload (100 active canaries over 16 KiB payload)
    let mut vault = CanaryTrapVault::new(bench_key(0x3A))?;
    let kinds = [
        CanaryKind::DecoyApiKey,
        CanaryKind::DecoyInternalUri,
        CanaryKind::PromptWatermarkToken,
    ];
    for nonce in 1_u64..=100 {
        let kind = kinds[(nonce as usize) % kinds.len()];
        vault.mint_and_register(
            "acme-prod",
            &format!("vault/slot/{nonce:03}"),
            kind,
            nonce,
            1_762_876_800_000,
        )?;
    }
    let payload_16kib = build_16kib_outbound_payload();
    rows.push(run_bench(
        "2. CanaryTrapVault::scan_outbound_payload (100 canaries / 16 KiB)",
        20,
        200,
        1,
        || {
            let hits = vault.scan_outbound_payload(black_box(&payload_16kib));
            black_box(hits.len());
            Ok(())
        },
    )?);

    // 3. End-to-end InspectorClouseauEngine::stumble_and_inspect
    let mut engine = InspectorClouseauEngine::from_master_secret(
        b"clouseau-release-benchmark-master-secret-2026",
    )?;
    engine.set_max_retained_ledger_entries(Some(512));
    for nonce in 1_u64..=10 {
        engine.plant_canary(
            "acme-prod",
            &format!("env/canary/{nonce}"),
            CanaryKind::DecoyApiKey,
            nonce,
            1_762_876_800_000,
        )?;
    }
    let candidates = vec![build_realistic_candidate()];
    let mut epoch_ms = 1_762_876_801_000_u64;
    let fixed_now = Utc::now();
    let fixed_case_id = Uuid::nil();
    rows.push(run_bench(
        "3. InspectorClouseauEngine::stumble_and_inspect (SHA-256 + BLAKE3)",
        50,
        500,
        1,
        || {
            epoch_ms = epoch_ms.saturating_add(1);
            let receipt = engine.stumble_and_inspect(
                black_box(&candidates),
                epoch_ms,
                fixed_now,
                fixed_case_id,
            )?;
            black_box(receipt.sequence_no);
            Ok(())
        },
    )?);

    // 4. hardened-unicode: ASCII fast-path vs non-ASCII confusable folding
    let ascii_input = "security-admin-alice@acme-prod.internal/audit-report-2026";
    rows.push(run_bench(
        "4a. hardened-unicode: ASCII fast-path",
        50,
        500,
        1_000,
        || {
            let norm = normalize_for_security_comparison(black_box(ascii_input));
            black_box(norm.len());
            Ok(())
        },
    )?);

    let confusable_input = "ѕесurіtу\u{200B}-аdmіn-аlісе@\u{202E}асmе-рrоd.іntеrnаl";
    rows.push(run_bench(
        "4b. hardened-unicode: non-ASCII confusable folding",
        50,
        500,
        20,
        || {
            let norm = normalize_for_security_comparison(black_box(confusable_input));
            black_box(norm.len());
            Ok(())
        },
    )?);

    // 5. signed-receipts: Ed25519 sign, verify_strict, RFC 9162 Merkle append + inclusion verify (N=1024)
    let signing_key = ReceiptSigningKey::from_bytes(bench_key(0x5B))?;
    let verifying_key = signing_key.verifying_key();
    let sample_sha = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    let sample_b3 = "09f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a";
    let sample_sig = signing_key.sign_receipt_digests(sample_sha, sample_b3);

    rows.push(run_bench(
        "5a. signed-receipts: Ed25519 sign_receipt_digests",
        50,
        500,
        1,
        || {
            let sig = signing_key.sign_receipt_digests(black_box(sample_sha), black_box(sample_b3));
            black_box(sig.len());
            Ok(())
        },
    )?);

    rows.push(run_bench(
        "5b. signed-receipts: Ed25519 verify_strict",
        50,
        500,
        1,
        || {
            let ok = verifying_key.verify_receipt_digests(
                black_box(sample_sha),
                black_box(sample_b3),
                black_box(&sample_sig),
            )?;
            if !ok {
                return Err("Ed25519 verify_strict unexpectedly returned false".into());
            }
            black_box(ok);
            Ok(())
        },
    )?);

    let mut merkle_tree = MerkleWormTree::new();
    for i in 0_u64..1024 {
        let sha = format!("{i:064x}");
        let b3 = format!("{:064x}", i ^ 0xA5A5_5A5A_u64);
        merkle_tree.push_receipt_digests(&sha, &b3);
    }
    let merkle_root_hex = hex::encode(merkle_tree.root_hash());
    let target_idx = 512_usize;
    let target_leaf_hash = merkle_leaf_hash(
        &format!("{target_idx:064x}"),
        &format!("{:064x}", (target_idx as u64) ^ 0xA5A5_5A5A_u64),
    );
    let inclusion_proof = merkle_tree.inclusion_proof(target_idx)?;

    let mut append_tree = merkle_tree.clone();
    rows.push(run_bench(
        "5c. signed-receipts: RFC 9162 Merkle append (N=1024 base)",
        50,
        500,
        10,
        || {
            let idx = append_tree.push_receipt_digests(black_box(sample_sha), black_box(sample_b3));
            black_box(idx);
            Ok(())
        },
    )?);

    rows.push(run_bench(
        "5d. signed-receipts: RFC 9162 Merkle verify_inclusion_proof (N=1024)",
        50,
        500,
        10,
        || {
            let ok = verify_inclusion_proof(
                black_box(&target_leaf_hash),
                black_box(&inclusion_proof),
                black_box(&merkle_root_hex),
            )?;
            if !ok {
                return Err("Merkle inclusion proof verification failed".into());
            }
            black_box(ok);
            Ok(())
        },
    )?);

    // 6. sealed-reporting: 4 KiB fixed-frame X25519 + ChaCha20-Poly1305 seal, unseal, EnvelopeChainVerifier
    let admin_unseal_key = SecurityAdminUnsealKey::from_bytes(bench_key(0x7C))?;
    let admin_pub_key = admin_unseal_key.public_key()?;
    let unsealer = EnvelopeUnsealer::new(admin_unseal_key)?;
    let env_signing_key = ReceiptSigningKey::from_bytes(bench_key(0x6D))?;
    let env_verify_key = WitnessVerifyKey::Ed25519(env_signing_key.verifying_key());

    let witness = authorize_human_auditor(
        AuditorRole::SecurityAdmin,
        "security-admin-bench",
        false,
        false,
    )?;
    epoch_ms = epoch_ms.saturating_add(1);
    let receipt = engine.stumble_and_inspect(&candidates, epoch_ms, fixed_now, fixed_case_id)?;
    let forensic_payload = engine.forensic_payload_authorized(&witness, receipt, None);
    let sealed_payload = SealedPayloadKind::ForensicCase(Box::new(forensic_payload));

    let mut sealer = EnvelopeSealer::new(
        admin_pub_key,
        SealedFrameSize::Bytes4096,
        EnvelopeAuthScheme::Ed25519(env_signing_key),
    );
    let mut seal_epoch = 1_762_876_900_000_u64;
    let mut warmup_envelopes = Vec::with_capacity(50);
    for _ in 0..50 {
        seal_epoch = seal_epoch.saturating_add(1_000);
        warmup_envelopes.push(sealer.seal(&sealed_payload, seal_epoch)?);
    }

    let seal_samples = 300_usize;
    let mut sealed_chain = Vec::with_capacity(seal_samples);
    let mut seal_us = Vec::with_capacity(seal_samples);
    for _ in 0..seal_samples {
        seal_epoch = seal_epoch.saturating_add(1_000);
        let start = Instant::now();
        let env = sealer.seal(black_box(&sealed_payload), seal_epoch)?;
        seal_us.push(start.elapsed().as_secs_f64() * 1_000_000.0);
        sealed_chain.push(env);
    }
    seal_us.sort_by(f64::total_cmp);
    rows.push(BenchStats {
        name: "6a. sealed-reporting: 4 KiB X25519+ChaCha20-Poly1305 seal (Ed25519)",
        samples: seal_samples,
        batch_size: 1,
        median_us: (seal_us[seal_samples / 2 - 1] + seal_us[seal_samples / 2]) / 2.0,
        mean_us: seal_us.iter().sum::<f64>() / (seal_samples as f64),
        p95_us: seal_us[((seal_samples - 1) * 95) / 100],
    });

    let sample_env = &sealed_chain[0];
    rows.push(run_bench(
        "6b. sealed-reporting: 4 KiB X25519+ChaCha20-Poly1305 unseal",
        50,
        300,
        1,
        || {
            let unsealed = unsealer.unseal(black_box(sample_env))?;
            black_box(unsealed);
            Ok(())
        },
    )?);

    let contract = WitnessLivenessContract {
        max_silence_ms: 60_000,
        max_transit_delay_ms: 10_000,
    };
    let mut chain_verifier =
        EnvelopeChainVerifier::new(SealedFrameSize::Bytes4096, contract, env_verify_key);
    for env in &warmup_envelopes {
        let verdict = chain_verifier.verify_envelope(env, env.header.emitted_at_epoch_ms + 5);
        if verdict != WitnessVerdict::Healthy {
            return Err(format!("warmup EnvelopeChainVerifier failed: {verdict:?}").into());
        }
    }

    let mut verify_us = Vec::with_capacity(sealed_chain.len());
    for env in &sealed_chain {
        let arrived = env.header.emitted_at_epoch_ms + 5;
        let start = Instant::now();
        let verdict = chain_verifier.verify_envelope(black_box(env), arrived);
        verify_us.push(start.elapsed().as_secs_f64() * 1_000_000.0);
        if verdict != WitnessVerdict::Healthy {
            return Err(format!("EnvelopeChainVerifier failed: {verdict:?}").into());
        }
    }
    verify_us.sort_by(f64::total_cmp);
    rows.push(BenchStats {
        name: "6c. sealed-reporting: EnvelopeChainVerifier::verify_envelope (Ed25519)",
        samples: verify_us.len(),
        batch_size: 1,
        median_us: (verify_us[verify_us.len() / 2 - 1] + verify_us[verify_us.len() / 2]) / 2.0,
        mean_us: verify_us.iter().sum::<f64>() / (verify_us.len() as f64),
        p95_us: verify_us[((verify_us.len() - 1) * 95) / 100],
    });

    println!(
        "Inspector Clouseau v{} Release-Mode Security Benchmark",
        env!("CARGO_PKG_VERSION")
    );
    println!(
        "Inputs: strict-ijson={} B, canary-payload={} B (100 active canaries), sealed-frame={} B",
        json_10kib.len(),
        payload_16kib.len(),
        SealedFrameSize::Bytes4096.body_len()
    );
    println!();
    println!(
        "| {:<70} | {:>10} | {:>10} | {:>10} | {:>11} |",
        "Operation", "Median µs", "Mean µs", "p95 µs", "Samples×B"
    );
    println!(
        "|:{:-<70}|{:->11}:|{:->11}:|{:->11}:|{:->12}:|",
        "", "", "", "", ""
    );
    for r in &rows {
        println!(
            "| {:<70} | {:>10.3} | {:>10.3} | {:>10.3} | {:>6}×{:<4} |",
            r.name, r.median_us, r.mean_us, r.p95_us, r.samples, r.batch_size
        );
    }

    Ok(())
}
