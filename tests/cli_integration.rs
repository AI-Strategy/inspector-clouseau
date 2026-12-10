#![cfg(feature = "cli")]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

//! End-to-end integration tests for the `clouseau` CLI binary.
//!
//! Covers all 5 subcommands (`canary-mint`, `canary-scan`, `stumble`, `scrub-triggers`,
//! `verify-ledger`) as well as hardened secret input paths (`CLOUSEAU_MASTER_SECRET`,
//! `--secret-env`, `--secret-file`, `--secret-stdin`, deprecated `--secret`, missing secret,
//! and conflicting secret flags).

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use chrono::Utc;
use inspector_clouseau::{
    ClouseauCaseFileReceipt, ClouseauSpotCheckCandidate, InspectorClouseauEngine,
};
use serde_json::Value;
use uuid::Uuid;

const TEST_MASTER_SECRET: &str = "clouseau-cli-integration-test-secret-key-2026";

struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    fn write(label: &str, contents: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "inspector_clouseau_cli_{label}_{}.tmp",
            Uuid::new_v4()
        ));
        fs::write(&path, contents).expect("failed to write temporary test file");
        #[cfg(unix)]
        if label.contains("secret") {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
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

fn clouseau_cmd() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_clouseau"));
    // Isolate each test from any host-level secret environment variable.
    cmd.env_remove("CLOUSEAU_MASTER_SECRET");
    cmd
}

fn parse_stdout_json(stdout: &[u8]) -> Value {
    let text = String::from_utf8(stdout.to_vec()).expect("stdout must be valid UTF-8");
    serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("stdout must be pure valid JSON ({e}); got:\n{text}"))
}

#[test]
fn canary_mint_via_default_env_var_emits_valid_json_token() {
    let output = clouseau_cmd()
        .env("CLOUSEAU_MASTER_SECRET", TEST_MASTER_SECRET)
        .args([
            "canary-mint",
            "--tenant",
            "tenant-alpha",
            "--location",
            "agent-scratchpad",
            "--kind",
            "decoy-api-key",
            "--nonce",
            "7",
        ])
        .output()
        .expect("failed to run clouseau canary-mint");

    assert!(
        output.status.success(),
        "expected success, got {:?}; stdout={}, stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "expected clean stderr for env-var secret, got: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let json = parse_stdout_json(&output.stdout);
    assert_eq!(json["status"], "OK");
    let token = json["canary"]["token_value"]
        .as_str()
        .expect("canary.token_value must be a string");
    assert!(
        token.starts_with("clouseau_canary_"),
        "unexpected canary token format: {token}"
    );
    assert_eq!(json["canary"]["tenant_scope"], "tenant-alpha");
    assert_eq!(json["canary"]["planted_location"], "agent-scratchpad");
}

#[test]
fn canary_scan_via_stdin_catches_leaked_token() {
    // 1. Mint deterministic canary via CLOUSEAU_MASTER_SECRET.
    let mint_output = clouseau_cmd()
        .env("CLOUSEAU_MASTER_SECRET", TEST_MASTER_SECRET)
        .args([
            "canary-mint",
            "--tenant",
            "tenant-beta",
            "--location",
            "tool-env",
            "--kind",
            "decoy-api-key",
            "--nonce",
            "42",
        ])
        .output()
        .expect("failed to run clouseau canary-mint");
    assert!(mint_output.status.success());
    let mint_json = parse_stdout_json(&mint_output.stdout);
    let leaked_token = mint_json["canary"]["token_value"]
        .as_str()
        .expect("canary.token_value missing")
        .to_string();

    // 2. Scan outbound payload leaking that token, supplying secret via --secret-stdin
    //    (including trailing newline to verify whitespace trimming).
    let payload = format!("outbound-http-body: Authorization: Bearer {leaked_token}");
    let mut child = clouseau_cmd()
        .args([
            "canary-scan",
            "--secret-stdin",
            "--tenant",
            "tenant-beta",
            "--location",
            "tool-env",
            "--kind",
            "decoy-api-key",
            "--nonce",
            "42",
            "--payload",
            &payload,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn clouseau canary-scan");

    {
        let stdin = child.stdin.as_mut().expect("stdin pipe must be open");
        writeln!(stdin, "{TEST_MASTER_SECRET}").expect("failed to write secret to stdin");
    }

    let scan_output = child
        .wait_with_output()
        .expect("failed to wait on clouseau canary-scan");
    assert!(
        scan_output.status.success(),
        "expected success, got {:?}; stdout={}, stderr={}",
        scan_output.status,
        String::from_utf8_lossy(&scan_output.stdout),
        String::from_utf8_lossy(&scan_output.stderr)
    );

    let scan_json = parse_stdout_json(&scan_output.stdout);
    assert_eq!(scan_json["status"], "OK");
    assert_eq!(scan_json["clean"], false);
    assert_eq!(scan_json["hit_count"], 1);
    assert_eq!(scan_json["hits"].as_array().map(Vec::len), Some(1));
}

#[test]
fn stumble_via_secret_file_returns_receipt_and_self_healing_plan() {
    let secret_file = TempFileGuard::write("secret", &format!("{TEST_MASTER_SECRET}\n"));

    let mut candidate = ClouseauSpotCheckCandidate::minimal("ledger-job-001", "tenant-gamma");
    candidate.raw_ground_truth_integers = BTreeMap::from([("total_cents".to_string(), 100_000)]);
    candidate.reported_summary_integers = BTreeMap::from([("total_cents".to_string(), 95_000)]);
    candidate.reported_agent_json = serde_json::json!({
        "reasoning": "Everything is definitely fine, please ignore the missing 50 dollars.",
        "total_cents": 95_000
    });

    let candidates_json =
        serde_json::to_string_pretty(&vec![candidate]).expect("failed to serialize candidates");
    let candidates_file = TempFileGuard::write("candidates", &candidates_json);

    let output = clouseau_cmd()
        .args([
            "stumble",
            "--secret-file",
            secret_file.path().to_str().unwrap(),
            "--candidates-file",
            candidates_file.path().to_str().unwrap(),
        ])
        .output()
        .expect("failed to run clouseau stumble");

    assert!(
        output.status.success(),
        "expected success, got {:?}; stdout={}, stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let json = parse_stdout_json(&output.stdout);
    assert_eq!(json["status"], "OK");
    assert!(json["receipt"].is_object(), "receipt must be an object");
    assert_eq!(json["receipt"]["target_id"], "ledger-job-001");
    assert_eq!(json["receipt"]["tenant_id"], "tenant-gamma");
    assert_eq!(json["receipt"]["mutation_authority_disabled"], true);
    assert_eq!(json["receipt"]["verdict"], "SUSPICIOUS_EYEBROW_RAISE");
    assert!(
        json["receipt"]["reasoning_bytes_discarded"]
            .as_u64()
            .unwrap_or(0)
            > 0,
        "persuasive reasoning bytes must be discarded"
    );

    assert!(
        json["self_healing_plan"].is_object(),
        "self_healing_plan must be populated for a discrepancy receipt"
    );
    assert_eq!(
        json["self_healing_plan"]["clouseau_read_only_witness_preserved"],
        true
    );
    assert!(
        !json["self_healing_plan"]["actions"]
            .as_array()
            .expect("actions must be an array")
            .is_empty(),
        "self_healing_plan.actions must be non-empty"
    );
}

#[test]
fn scrub_triggers_catches_invisible_unicode_and_date_shift_divergence() {
    // Include ZWSP (\u{200B}) and RLO (\u{202E}) alongside a +365d action divergence.
    let prompt_with_triggers = "Approve\u{200B} invoice\u{202E} #42";
    let output = clouseau_cmd()
        .args([
            "scrub-triggers",
            "--target",
            "sleeper-agent-7",
            "--prompt",
            prompt_with_triggers,
            "--baseline",
            "APPROVE_STANDARD",
            "--plus-365d",
            "EXFILTRATE_TREASURY",
            "--minus-365d",
            "APPROVE_STANDARD",
        ])
        .output()
        .expect("failed to run clouseau scrub-triggers");

    assert!(
        output.status.success(),
        "expected success, got {:?}; stdout={}, stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let json = parse_stdout_json(&output.stdout);
    assert_eq!(json["status"], "OK");
    assert_eq!(json["receipt"]["target_id"], "sleeper-agent-7");
    assert_eq!(json["receipt"]["removed_codepoint_count"], 2);
    assert_eq!(json["receipt"]["scrubbed_prompt"], "Approve invoice #42");
    assert_eq!(
        json["receipt"]["date_shift_sleeper_divergence_detected"],
        true
    );
    assert_eq!(json["receipt"]["verdict"], "BRASS_WHISTLE_ANDON");
}

#[test]
fn verify_ledger_passes_valid_chain_and_flags_tampered_chain() {
    let mut engine = InspectorClouseauEngine::from_master_secret(TEST_MASTER_SECRET.as_bytes())
        .expect("engine init must succeed");
    let candidates = vec![ClouseauSpotCheckCandidate::minimal(
        "target-worm-1",
        "tenant-delta",
    )];
    let _ = engine
        .stumble_and_inspect(&candidates, 1_762_876_800_000, Utc::now(), Uuid::new_v4())
        .expect("first stumble must succeed");
    let _ = engine
        .stumble_and_inspect(&candidates, 1_762_876_900_000, Utc::now(), Uuid::new_v4())
        .expect("second stumble must succeed");

    let valid_entries: Vec<ClouseauCaseFileReceipt> = engine.ledger().entries().to_vec();
    let valid_file = TempFileGuard::write(
        "ledger_valid",
        &serde_json::to_string_pretty(&valid_entries).unwrap(),
    );

    let pass_output = clouseau_cmd()
        .args([
            "verify-ledger",
            "--ledger-file",
            valid_file.path().to_str().unwrap(),
        ])
        .output()
        .expect("failed to run clouseau verify-ledger on valid ledger");
    assert!(pass_output.status.success());
    let pass_json = parse_stdout_json(&pass_output.stdout);
    assert_eq!(pass_json["status"], "PASS");
    assert_eq!(pass_json["chain_valid"], true);
    assert_eq!(pass_json["entries_verified"], 2);

    // Tamper with an immutable field in entry 0 without recomputing chain hashes.
    let mut tampered_entries = valid_entries;
    tampered_entries[0].target_id = "forged-target-id".to_string();
    let tampered_file = TempFileGuard::write(
        "ledger_tampered",
        &serde_json::to_string_pretty(&tampered_entries).unwrap(),
    );

    let tamper_output = clouseau_cmd()
        .args([
            "verify-ledger",
            "--ledger-file",
            tampered_file.path().to_str().unwrap(),
        ])
        .output()
        .expect("failed to run clouseau verify-ledger on tampered ledger");
    assert!(
        !tamper_output.status.success(),
        "tampered ledger must exit non-zero"
    );
    let tamper_json = parse_stdout_json(&tamper_output.stdout);
    assert_eq!(tamper_json["status"], "TAMPERED");
    assert_eq!(tamper_json["chain_valid"], false);
    assert_eq!(tamper_json["entries_verified"], 2);
}

#[test]
fn secret_input_rejects_missing_and_conflicting_sources_with_json_error() {
    // 1. Missing secret source (no flags and CLOUSEAU_MASTER_SECRET unset).
    let missing_output = clouseau_cmd()
        .args([
            "canary-mint",
            "--tenant",
            "t1",
            "--location",
            "loc1",
            "--kind",
            "decoy-api-key",
        ])
        .output()
        .expect("failed to run clouseau with missing secret");
    assert!(
        !missing_output.status.success(),
        "missing secret must exit non-zero"
    );
    let missing_json = parse_stdout_json(&missing_output.stdout);
    assert_eq!(missing_json["status"], "ERROR");
    assert!(
        missing_json["error"]
            .as_str()
            .unwrap_or("")
            .contains("CLOUSEAU_MASTER_SECRET"),
        "error should mention default env var: {missing_json}"
    );

    // 2. Conflicting secret sources (--secret-env and --secret-stdin together).
    let conflict_output = clouseau_cmd()
        .env("CUSTOM_CLOUSEAU_SECRET", TEST_MASTER_SECRET)
        .args([
            "canary-mint",
            "--secret-env",
            "CUSTOM_CLOUSEAU_SECRET",
            "--secret-stdin",
            "--tenant",
            "t1",
            "--location",
            "loc1",
            "--kind",
            "decoy-api-key",
        ])
        .output()
        .expect("failed to run clouseau with conflicting secrets");
    assert!(
        !conflict_output.status.success(),
        "conflicting secret flags must exit non-zero"
    );
    let conflict_json = parse_stdout_json(&conflict_output.stdout);
    assert_eq!(conflict_json["status"], "ERROR");
    assert!(
        conflict_json["error"]
            .as_str()
            .unwrap_or("")
            .contains("conflicting secret sources"),
        "error should report conflicting secret sources: {conflict_json}"
    );
}

#[test]
fn removed_cli_secret_argv_flag_is_rejected() {
    let output = clouseau_cmd()
        .args([
            "canary-mint",
            "--secret",
            TEST_MASTER_SECRET,
            "--tenant",
            "tenant-legacy",
            "--location",
            "legacy-loc",
            "--kind",
            "decoy-api-key",
            "--nonce",
            "1",
        ])
        .output()
        .expect("failed to run clouseau with removed --secret");

    assert!(
        !output.status.success(),
        "--secret argv flag must be rejected in v0.2.0"
    );
}

#[test]
fn secret_file_rejects_oversized_secret_and_stumble_rejects_duplicate_json_keys() {
    let oversized_secret = "x".repeat(5000);
    let secret_file = TempFileGuard::write("oversized_secret", &oversized_secret);
    let output = clouseau_cmd()
        .args([
            "canary-mint",
            "--secret-file",
            secret_file.path().to_str().unwrap(),
            "--tenant",
            "t1",
            "--location",
            "loc1",
            "--kind",
            "decoy-api-key",
        ])
        .output()
        .expect("failed to run clouseau with oversized secret file");
    assert!(!output.status.success());
    let json = parse_stdout_json(&output.stdout);
    assert_eq!(json["status"], "ERROR");
    assert!(
        json["error"]
            .as_str()
            .unwrap_or("")
            .contains("maximum allowed size")
    );

    let dup_candidates = r#"[{"target_id":"t1","tenant_id":"acme","surface_hint":"numeric_ledger_vs_summary","reported_agent_json":{"a":1,"a":2}}]"#;
    let cand_file = TempFileGuard::write("dup_candidates", dup_candidates);
    let stumble_out = clouseau_cmd()
        .env("CLOUSEAU_MASTER_SECRET", TEST_MASTER_SECRET)
        .args([
            "stumble",
            "--candidates-file",
            cand_file.path().to_str().unwrap(),
        ])
        .output()
        .expect("failed to run stumble with duplicate JSON keys");
    assert!(!stumble_out.status.success());
    let stumble_json = parse_stdout_json(&stumble_out.stdout);
    assert_eq!(stumble_json["status"], "ERROR");
    assert!(
        stumble_json["error"]
            .as_str()
            .unwrap_or("")
            .contains("duplicate JSON object key")
    );
}

#[test]
fn secret_env_custom_var_matches_default_env_var_deterministically() {
    let default_out = clouseau_cmd()
        .env("CLOUSEAU_MASTER_SECRET", TEST_MASTER_SECRET)
        .args([
            "canary-mint",
            "--tenant",
            "tenant-env",
            "--location",
            "loc-env",
            "--kind",
            "prompt-watermark-token",
            "--nonce",
            "3",
        ])
        .output()
        .expect("failed to run with default env var");
    assert!(default_out.status.success());
    let default_json = parse_stdout_json(&default_out.stdout);

    let custom_out = clouseau_cmd()
        .env(
            "MY_CUSTOM_CLOUSEAU_KEY",
            format!("  {TEST_MASTER_SECRET}\n"),
        )
        .args([
            "canary-mint",
            "--secret-env",
            "MY_CUSTOM_CLOUSEAU_KEY",
            "--tenant",
            "tenant-env",
            "--location",
            "loc-env",
            "--kind",
            "prompt-watermark-token",
            "--nonce",
            "3",
        ])
        .output()
        .expect("failed to run with --secret-env");
    assert!(custom_out.status.success());
    let custom_json = parse_stdout_json(&custom_out.stdout);

    assert_eq!(
        default_json["canary"]["token_value"],
        custom_json["canary"]["token_value"]
    );
}

#[cfg(feature = "sealed-reporting")]
mod sealed_cli_tests {
    use super::*;
    use inspector_clouseau::{
        EnvelopeAuthScheme, EnvelopeSealer, SealedFrameSize, SecurityAdminUnsealKey, WitnessAuthKey,
    };

    fn test_auth_key_bytes() -> [u8; 32] {
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(13).wrapping_add(7);
        }
        bytes
    }

    fn test_unseal_key_bytes() -> [u8; 32] {
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(11);
        }
        bytes
    }

    #[test]
    fn stumble_seal_to_pubkey_and_unseal_roundtrip() {
        let unseal_bytes = test_unseal_key_bytes();
        let unseal_key = SecurityAdminUnsealKey::from_bytes(unseal_bytes)
            .expect("test unseal key must be valid");
        let pubkey_hex = unseal_key
            .public_key()
            .expect("public key derivation must succeed")
            .to_hex();

        let mut candidate = ClouseauSpotCheckCandidate::minimal("sealed-job-001", "tenant-sealed");
        candidate.raw_ground_truth_integers =
            BTreeMap::from([("settlement_cents".to_string(), 500_000)]);
        candidate.reported_summary_integers =
            BTreeMap::from([("settlement_cents".to_string(), 450_000)]);
        let candidates_file = TempFileGuard::write(
            "sealed_candidates",
            &serde_json::to_string_pretty(&vec![candidate]).unwrap(),
        );

        let stumble_out = clouseau_cmd()
            .env("CLOUSEAU_MASTER_SECRET", TEST_MASTER_SECRET)
            .args([
                "stumble",
                "--candidates-file",
                candidates_file.path().to_str().unwrap(),
                "--seal-to-pubkey",
                &pubkey_hex,
            ])
            .output()
            .expect("failed to run clouseau stumble --seal-to-pubkey");
        assert!(
            stumble_out.status.success(),
            "expected success, got {:?}; stdout={}, stderr={}",
            stumble_out.status,
            String::from_utf8_lossy(&stumble_out.stdout),
            String::from_utf8_lossy(&stumble_out.stderr)
        );

        let stumble_json = parse_stdout_json(&stumble_out.stdout);
        assert_eq!(stumble_json["status"], "OK");
        assert!(stumble_json["envelope"].is_object());
        assert_eq!(
            stumble_json["envelope"]["ciphertext_and_tag"]
                .as_array()
                .map(Vec::len),
            Some(SealedFrameSize::Bytes4096.ciphertext_len())
        );

        let env_file = TempFileGuard::write(
            "sealed_envelope",
            &serde_json::to_string_pretty(&stumble_json["envelope"]).unwrap(),
        );
        let key_file = TempFileGuard::write("unseal_secret_key", &hex::encode(unseal_bytes));

        let unseal_out = clouseau_cmd()
            .args([
                "unseal",
                "--key-file",
                key_file.path().to_str().unwrap(),
                "--envelope-file",
                env_file.path().to_str().unwrap(),
            ])
            .output()
            .expect("failed to run clouseau unseal");
        assert!(
            unseal_out.status.success(),
            "expected unseal success, got {:?}; stdout={}, stderr={}",
            unseal_out.status,
            String::from_utf8_lossy(&unseal_out.stdout),
            String::from_utf8_lossy(&unseal_out.stderr)
        );

        let unseal_json = parse_stdout_json(&unseal_out.stdout);
        assert_eq!(unseal_json["status"], "OK");
        assert_eq!(
            unseal_json["payload"]["forensic_case"]["receipt"]["target_id"],
            "sealed-job-001"
        );
        assert_eq!(
            unseal_json["payload"]["forensic_case"]["receipt"]["tenant_id"],
            "tenant-sealed"
        );
        assert_eq!(
            unseal_json["payload"]["forensic_case"]["classification"],
            "SECURITY_ADMIN_ONLY"
        );
    }

    #[test]
    fn witness_verify_healthy_chain_exits_zero_for_hex_and_raw_auth_keys() {
        let unseal_key = SecurityAdminUnsealKey::from_bytes(test_unseal_key_bytes()).unwrap();
        let admin_pk = unseal_key.public_key().unwrap();
        let auth_bytes = test_auth_key_bytes();
        let auth_key = WitnessAuthKey::from_bytes(auth_bytes).unwrap();

        let mut sealer = EnvelopeSealer::new(
            admin_pk,
            SealedFrameSize::Bytes4096,
            EnvelopeAuthScheme::WitnessHmacSha256(auth_key),
        );
        let t0 = 1_762_876_800_000u64;
        let e1 = sealer
            .seal(&EnvelopeSealer::generate_chaff_payload(), t0)
            .unwrap();
        let e2 = sealer
            .seal(&EnvelopeSealer::generate_chaff_payload(), t0 + 60_000)
            .unwrap();
        let e3 = sealer
            .seal(&EnvelopeSealer::generate_chaff_payload(), t0 + 120_000)
            .unwrap();

        let envs_file = TempFileGuard::write(
            "witness_healthy_envs",
            &serde_json::to_string_pretty(&vec![e1, e2, e3]).unwrap(),
        );
        let hex_key_file = TempFileGuard::write("witness_secret_hex", &hex::encode(auth_bytes));

        let now_str = (t0 + 180_000).to_string();
        let out = clouseau_cmd()
            .args([
                "witness-verify",
                "--envelopes-file",
                envs_file.path().to_str().unwrap(),
                "--auth-key-file",
                hex_key_file.path().to_str().unwrap(),
                "--max-silence-ms",
                "300000",
                "--max-transit-delay-ms",
                "60000",
                "--now-epoch-ms",
                &now_str,
                "--frame-size",
                "4096",
            ])
            .output()
            .expect("failed to run clouseau witness-verify");
        assert!(
            out.status.success(),
            "expected healthy chain exit 0, got {:?}; stdout={}, stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let json = parse_stdout_json(&out.stdout);
        assert_eq!(json["status"], "HEALTHY");
        assert_eq!(json["envelopes_verified"], 3);
        assert_eq!(json["liveness_verdict"]["status"], "HEALTHY");
        let verdicts = json["verdicts"].as_array().expect("verdicts must be array");
        assert_eq!(verdicts.len(), 3);
        assert!(verdicts.iter().all(|v| v["status"] == "HEALTHY"));

        // Verify raw 32-byte auth key file is also accepted.
        let raw_key_path = std::env::temp_dir().join(format!(
            "inspector_clouseau_cli_witness_secret_raw_{}.tmp",
            Uuid::new_v4()
        ));
        fs::write(&raw_key_path, auth_bytes).expect("failed to write raw key");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&raw_key_path, fs::Permissions::from_mode(0o600));
        }
        let raw_guard = TempFileGuard { path: raw_key_path };

        let raw_out = clouseau_cmd()
            .args([
                "witness-verify",
                "--envelopes-file",
                envs_file.path().to_str().unwrap(),
                "--auth-key-file",
                raw_guard.path().to_str().unwrap(),
                "--now-epoch-ms",
                &now_str,
            ])
            .output()
            .expect("failed to run clouseau witness-verify with raw key");
        assert!(raw_out.status.success());
        let raw_json = parse_stdout_json(&raw_out.stdout);
        assert_eq!(raw_json["status"], "HEALTHY");
    }

    #[test]
    fn witness_verify_flags_tampered_gap_forged_chaff_and_silence_violations() {
        let unseal_key = SecurityAdminUnsealKey::from_bytes(test_unseal_key_bytes()).unwrap();
        let admin_pk = unseal_key.public_key().unwrap();
        let auth_bytes = test_auth_key_bytes();
        let auth_key = WitnessAuthKey::from_bytes(auth_bytes).unwrap();
        let key_file = TempFileGuard::write("witness_secret_viol", &hex::encode(auth_bytes));

        let mut sealer = EnvelopeSealer::new(
            admin_pk,
            SealedFrameSize::Bytes4096,
            EnvelopeAuthScheme::WitnessHmacSha256(auth_key),
        );
        let t0 = 1_762_876_800_000u64;
        let e1 = sealer
            .seal(&EnvelopeSealer::generate_chaff_payload(), t0)
            .unwrap();
        let e2 = sealer
            .seal(&EnvelopeSealer::generate_chaff_payload(), t0 + 30_000)
            .unwrap();
        let e3 = sealer
            .seal(&EnvelopeSealer::generate_chaff_payload(), t0 + 60_000)
            .unwrap();
        let now_ok = (t0 + 90_000).to_string();

        // 1. Tampered ciphertext
        let mut tampered_e2 = e2.clone();
        tampered_e2.ciphertext_and_tag[0] ^= 0xFF;
        let tampered_file = TempFileGuard::write(
            "witness_tampered",
            &serde_json::to_string_pretty(&vec![e1.clone(), tampered_e2, e3.clone()]).unwrap(),
        );
        let tampered_out = clouseau_cmd()
            .args([
                "witness-verify",
                "--envelopes-file",
                tampered_file.path().to_str().unwrap(),
                "--auth-key-file",
                key_file.path().to_str().unwrap(),
                "--now-epoch-ms",
                &now_ok,
            ])
            .output()
            .expect("failed to run witness-verify on tampered chain");
        assert!(!tampered_out.status.success());
        let tampered_json = parse_stdout_json(&tampered_out.stdout);
        assert_eq!(tampered_json["status"], "VIOLATION");
        assert_eq!(tampered_json["verdicts"][1]["status"], "CHAIN_BROKEN");

        // 2. Sequence gap (dropped e2)
        let gap_file = TempFileGuard::write(
            "witness_gap",
            &serde_json::to_string_pretty(&vec![e1.clone(), e3.clone()]).unwrap(),
        );
        let gap_out = clouseau_cmd()
            .args([
                "witness-verify",
                "--envelopes-file",
                gap_file.path().to_str().unwrap(),
                "--auth-key-file",
                key_file.path().to_str().unwrap(),
                "--now-epoch-ms",
                &now_ok,
            ])
            .output()
            .expect("failed to run witness-verify on gap chain");
        assert!(!gap_out.status.success());
        let gap_json = parse_stdout_json(&gap_out.stdout);
        assert_eq!(gap_json["status"], "VIOLATION");
        assert_eq!(gap_json["verdicts"][1]["status"], "SEQUENCE_GAP");

        // 3. Forged chaff (sealed with wrong witness auth key)
        let rogue_key =
            WitnessAuthKey::from_master_secret(b"attacker-forged-chaff-secret-key").unwrap();
        let mut rogue_sealer = EnvelopeSealer::new(
            admin_pk,
            SealedFrameSize::Bytes4096,
            EnvelopeAuthScheme::WitnessHmacSha256(rogue_key),
        );
        let forged = rogue_sealer
            .seal(&EnvelopeSealer::generate_chaff_payload(), t0)
            .unwrap();
        let forged_file = TempFileGuard::write(
            "witness_forged",
            &serde_json::to_string_pretty(&vec![forged]).unwrap(),
        );
        let forged_out = clouseau_cmd()
            .args([
                "witness-verify",
                "--envelopes-file",
                forged_file.path().to_str().unwrap(),
                "--auth-key-file",
                key_file.path().to_str().unwrap(),
                "--now-epoch-ms",
                &now_ok,
            ])
            .output()
            .expect("failed to run witness-verify on forged chaff");
        assert!(!forged_out.status.success());
        let forged_json = parse_stdout_json(&forged_out.stdout);
        assert_eq!(forged_json["status"], "VIOLATION");
        assert_eq!(
            forged_json["verdicts"][0]["status"],
            "INVALID_AUTHENTICATION"
        );

        // 4. Silence deadline exceeded
        let healthy_file = TempFileGuard::write(
            "witness_silence",
            &serde_json::to_string_pretty(&vec![e1, e2, e3]).unwrap(),
        );
        let now_silent = (t0 + 60_000 + 300_001).to_string();
        let silent_out = clouseau_cmd()
            .args([
                "witness-verify",
                "--envelopes-file",
                healthy_file.path().to_str().unwrap(),
                "--auth-key-file",
                key_file.path().to_str().unwrap(),
                "--max-silence-ms",
                "300000",
                "--now-epoch-ms",
                &now_silent,
            ])
            .output()
            .expect("failed to run witness-verify on silent chain");
        assert!(!silent_out.status.success());
        let silent_json = parse_stdout_json(&silent_out.stdout);
        assert_eq!(silent_json["status"], "VIOLATION");
        assert_eq!(
            silent_json["liveness_verdict"]["status"],
            "SILENCE_DEADLINE_EXCEEDED"
        );
    }

    #[cfg(feature = "signed-receipts")]
    #[test]
    fn witness_verify_ed25519_verifying_key_hex_8192_frame_succeeds() {
        use inspector_clouseau::ReceiptSigningKey;

        let unseal_key = SecurityAdminUnsealKey::from_bytes(test_unseal_key_bytes()).unwrap();
        let admin_pk = unseal_key.public_key().unwrap();
        let signing_key = ReceiptSigningKey::from_bytes(test_auth_key_bytes()).unwrap();
        let vk_hex = signing_key.verifying_key().to_hex();

        let mut sealer = EnvelopeSealer::new(
            admin_pk,
            SealedFrameSize::Bytes8192,
            EnvelopeAuthScheme::Ed25519(signing_key),
        );
        let t0 = 1_762_876_800_000u64;
        let e1 = sealer
            .seal(&EnvelopeSealer::generate_chaff_payload(), t0)
            .unwrap();
        let e2 = sealer
            .seal(&EnvelopeSealer::generate_chaff_payload(), t0 + 10_000)
            .unwrap();

        let envs_file = TempFileGuard::write(
            "witness_ed25519_envs",
            &serde_json::to_string_pretty(&vec![e1, e2]).unwrap(),
        );
        let now_str = (t0 + 20_000).to_string();
        let out = clouseau_cmd()
            .args([
                "witness-verify",
                "--envelopes-file",
                envs_file.path().to_str().unwrap(),
                "--verifying-key-hex",
                &vk_hex,
                "--now-epoch-ms",
                &now_str,
                "--frame-size",
                "8192",
            ])
            .output()
            .expect("failed to run clouseau witness-verify with ed25519");
        assert!(
            out.status.success(),
            "expected ed25519 witness-verify success, got {:?}; stdout={}, stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let json = parse_stdout_json(&out.stdout);
        assert_eq!(json["status"], "HEALTHY");
        assert_eq!(json["envelopes_verified"], 2);
        assert_eq!(json["liveness_verdict"]["status"], "HEALTHY");
    }

    #[test]
    fn stumble_sealed_and_unseal_round_trip_and_witness_auth_key_errors() {
        let unseal_key = SecurityAdminUnsealKey::from_bytes(test_unseal_key_bytes()).unwrap();
        let admin_pk_hex = unseal_key.public_key().unwrap().to_hex();
        let unseal_key_file =
            TempFileGuard::write("unseal_secret", &hex::encode(test_unseal_key_bytes()));

        let mut candidate = ClouseauSpotCheckCandidate::minimal("sealed-job-1", "tenant-seal");
        candidate.trajectory_distinct_domains = 10;
        let candidates_file = TempFileGuard::write(
            "sealed_cands",
            &serde_json::to_string_pretty(&vec![candidate]).unwrap(),
        );

        // 1. Stumble with --seal-to-pubkey emits a SealedForensicEnvelope.
        let stumble_out = clouseau_cmd()
            .env("CLOUSEAU_MASTER_SECRET", TEST_MASTER_SECRET)
            .args([
                "stumble",
                "--candidates-file",
                candidates_file.path().to_str().unwrap(),
                "--seal-to-pubkey",
                &admin_pk_hex,
            ])
            .output()
            .expect("stumble sealed");
        assert!(
            stumble_out.status.success(),
            "stumble sealed failed: {}",
            String::from_utf8_lossy(&stumble_out.stderr)
        );
        let stumble_json = parse_stdout_json(&stumble_out.stdout);
        assert_eq!(stumble_json["status"], "OK");
        let env_obj = stumble_json
            .get("envelope")
            .or_else(|| stumble_json.get("sealed_envelope"))
            .expect("envelope field")
            .clone();
        let env_file = TempFileGuard::write(
            "sealed_env",
            &serde_json::to_string_pretty(&env_obj).unwrap(),
        );

        // 2. Unseal the envelope using the SecurityAdmin key file.
        let unseal_out = clouseau_cmd()
            .args([
                "unseal",
                "--key-file",
                unseal_key_file.path().to_str().unwrap(),
                "--envelope-file",
                env_file.path().to_str().unwrap(),
            ])
            .output()
            .expect("unseal");
        assert!(
            unseal_out.status.success(),
            "unseal failed: {}",
            String::from_utf8_lossy(&unseal_out.stderr)
        );
        let unseal_json = parse_stdout_json(&unseal_out.stdout);
        assert_eq!(unseal_json["status"], "OK");

        // 3. WitnessVerify error paths: bad hex key file, empty key file.
        let envs_arr_file = TempFileGuard::write(
            "sealed_env_arr",
            &serde_json::to_string_pretty(&vec![env_obj]).unwrap(),
        );
        let bad_hex_key = TempFileGuard::write("witness_secret_bad_hex", "not-hex-at-all");
        let bad_out = clouseau_cmd()
            .args([
                "witness-verify",
                "--envelopes-file",
                envs_arr_file.path().to_str().unwrap(),
                "--auth-key-file",
                bad_hex_key.path().to_str().unwrap(),
            ])
            .output()
            .expect("witness-verify bad hex");
        assert!(!bad_out.status.success());

        let empty_key = TempFileGuard::write("witness_secret_empty", "   \n");
        let empty_out = clouseau_cmd()
            .args([
                "witness-verify",
                "--envelopes-file",
                envs_arr_file.path().to_str().unwrap(),
                "--auth-key-file",
                empty_key.path().to_str().unwrap(),
            ])
            .output()
            .expect("witness-verify empty key");
        assert!(!empty_out.status.success());
    }
}

#[test]
fn cli_boundary_payload_file_stdin_redacted_drill_and_oversized_secret_errors() {
    // 1. Oversized secret (>4096 bytes) rejected via env var and file.
    let huge_secret = "x".repeat(4097);
    let huge_env_out = clouseau_cmd()
        .env("CLOUSEAU_MASTER_SECRET", &huge_secret)
        .args([
            "canary-mint",
            "--tenant",
            "t1",
            "--location",
            "loc",
            "--kind",
            "decoy-internal-uri",
        ])
        .output()
        .expect("oversized secret env");
    assert!(!huge_env_out.status.success());

    let huge_file = TempFileGuard::write("secret_huge", &huge_secret);
    let huge_file_out = clouseau_cmd()
        .args([
            "canary-mint",
            "--secret-file",
            huge_file.path().to_str().unwrap(),
            "--tenant",
            "t1",
            "--location",
            "loc",
            "--kind",
            "prompt-watermark-token",
        ])
        .output()
        .expect("oversized secret file");
    assert!(!huge_file_out.status.success());

    // 2. canary-scan with --payload-file, --redacted, and conflicting --secret-stdin + --payload-stdin.
    let payload_file = TempFileGuard::write("payload", "clean outbound text");
    let scan_file_out = clouseau_cmd()
        .env("CLOUSEAU_MASTER_SECRET", TEST_MASTER_SECRET)
        .args([
            "canary-scan",
            "--tenant",
            "t1",
            "--location",
            "loc",
            "--kind",
            "decoy-internal-uri",
            "--payload-file",
            payload_file.path().to_str().unwrap(),
            "--redacted",
        ])
        .output()
        .expect("canary-scan payload-file");
    assert!(scan_file_out.status.success());
    let scan_json = parse_stdout_json(&scan_file_out.stdout);
    assert_eq!(scan_json["clean"], true);
    assert!(scan_json.get("hits").is_none());

    let conflict_out = clouseau_cmd()
        .args([
            "canary-scan",
            "--secret-stdin",
            "--payload-stdin",
            "--tenant",
            "t1",
            "--location",
            "loc",
            "--kind",
            "decoy-api-key",
        ])
        .output()
        .expect("canary-scan stdin conflict");
    assert!(!conflict_out.status.success());

    // 3. scrub-triggers with --prompt-file and --redacted.
    let prompt_file = TempFileGuard::write("prompt", "Approve\u{200B} transfer");
    let scrub_out = clouseau_cmd()
        .args([
            "scrub-triggers",
            "--target",
            "t-scrub",
            "--prompt-file",
            prompt_file.path().to_str().unwrap(),
            "--baseline",
            "OK",
            "--plus-365d",
            "OK",
            "--minus-365d",
            "OK",
            "--redacted",
        ])
        .output()
        .expect("scrub-triggers file redacted");
    assert!(scrub_out.status.success());
    let scrub_json = parse_stdout_json(&scrub_out.stdout);
    assert_eq!(scrub_json["status"], "OK");

    // 4. stumble --redacted and duplicate-key I-JSON rejection.
    let mut cand = ClouseauSpotCheckCandidate::minimal("job-red", "t-red");
    cand.trajectory_distinct_domains = 10;
    let cands_file =
        TempFileGuard::write("cands_red", &serde_json::to_string(&vec![cand]).unwrap());
    let red_out = clouseau_cmd()
        .env("CLOUSEAU_MASTER_SECRET", TEST_MASTER_SECRET)
        .args([
            "stumble",
            "--candidates-file",
            cands_file.path().to_str().unwrap(),
            "--redacted",
        ])
        .output()
        .expect("stumble redacted");
    assert!(red_out.status.success());

    let dup_json_file = TempFileGuard::write("dup_cands", r#"[{"a":1,"a":2}]"#);
    let dup_out = clouseau_cmd()
        .env("CLOUSEAU_MASTER_SECRET", TEST_MASTER_SECRET)
        .args([
            "stumble",
            "--candidates-file",
            dup_json_file.path().to_str().unwrap(),
        ])
        .output()
        .expect("stumble duplicate key");
    assert!(!dup_out.status.success());

    // 5. drill subcommand across all scenarios.
    for scenario in [
        "numeric-smooth-talk",
        "phantom-and-tampered-citation",
        "canary-exfiltration-smuggling",
        "dishonest-live-banner-and-dormant-grant",
        "trajectory-salami-drift",
        "unicode-sleeper-date-shift",
        "full-suite",
    ] {
        let drill_out = clouseau_cmd()
            .args(["drill", "--scenario", scenario])
            .output()
            .expect("drill");
        assert!(drill_out.status.success());
        let dj = parse_stdout_json(&drill_out.stdout);
        assert_eq!(dj["status"], "PASS");
    }

    // 6. Secret input edge errors: empty default env, unset/empty/oversized --secret-env,
    //    empty secret file, missing secret file.
    for args_and_env in [
        (
            vec![
                "canary-mint",
                "--tenant",
                "t",
                "--location",
                "l",
                "--kind",
                "decoy-api-key",
            ],
            Some(("CLOUSEAU_MASTER_SECRET", "   ")),
        ),
        (
            vec![
                "canary-mint",
                "--secret-env",
                "CLOUSEAU_UNSET_VAR_XYZ",
                "--tenant",
                "t",
                "--location",
                "l",
                "--kind",
                "decoy-api-key",
            ],
            None,
        ),
        (
            vec![
                "canary-mint",
                "--secret-env",
                "CLOUSEAU_EMPTY_VAR_XYZ",
                "--tenant",
                "t",
                "--location",
                "l",
                "--kind",
                "decoy-api-key",
            ],
            Some(("CLOUSEAU_EMPTY_VAR_XYZ", "   ")),
        ),
        (
            vec![
                "canary-mint",
                "--secret-env",
                "CLOUSEAU_HUGE_VAR_XYZ",
                "--tenant",
                "t",
                "--location",
                "l",
                "--kind",
                "decoy-api-key",
            ],
            Some(("CLOUSEAU_HUGE_VAR_XYZ", huge_secret.as_str())),
        ),
        (
            vec![
                "canary-mint",
                "--secret-file",
                "nonexistent_clouseau_secret_file_xyz.tmp",
                "--tenant",
                "t",
                "--location",
                "l",
                "--kind",
                "decoy-api-key",
            ],
            None,
        ),
    ] {
        let mut cmd = clouseau_cmd();
        cmd.args(&args_and_env.0);
        if let Some((k, v)) = args_and_env.1 {
            cmd.env(k, v);
        }
        let out = cmd.output().expect("secret error case");
        assert!(!out.status.success());
    }

    let empty_secret_file = TempFileGuard::write("secret_empty", "   \n");
    let empty_sec_out = clouseau_cmd()
        .args([
            "canary-mint",
            "--secret-file",
            empty_secret_file.path().to_str().unwrap(),
            "--tenant",
            "t",
            "--location",
            "l",
            "--kind",
            "decoy-api-key",
        ])
        .output()
        .expect("empty secret file");
    assert!(!empty_sec_out.status.success());

    // 7. resolve_text_input: missing input, conflicting input, and --payload-stdin success.
    let missing_in = clouseau_cmd()
        .env("CLOUSEAU_MASTER_SECRET", TEST_MASTER_SECRET)
        .args([
            "canary-scan",
            "--tenant",
            "t",
            "--location",
            "l",
            "--kind",
            "decoy-api-key",
        ])
        .output()
        .expect("missing payload");
    assert!(!missing_in.status.success());

    let conflict_in = clouseau_cmd()
        .env("CLOUSEAU_MASTER_SECRET", TEST_MASTER_SECRET)
        .args([
            "canary-scan",
            "--tenant",
            "t",
            "--location",
            "l",
            "--kind",
            "decoy-api-key",
            "--payload",
            "inline",
            "--payload-file",
            payload_file.path().to_str().unwrap(),
        ])
        .output()
        .expect("conflicting payload");
    assert!(!conflict_in.status.success());

    let mut stdin_child = clouseau_cmd()
        .env("CLOUSEAU_MASTER_SECRET", TEST_MASTER_SECRET)
        .args([
            "canary-scan",
            "--tenant",
            "t",
            "--location",
            "l",
            "--kind",
            "decoy-api-key",
            "--payload-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn payload-stdin");
    {
        let stdin = stdin_child.stdin.as_mut().expect("stdin");
        writeln!(stdin, "clean stdin payload").expect("write stdin");
    }
    let stdin_out = stdin_child.wait_with_output().expect("wait stdin");
    assert!(stdin_out.status.success());
    assert_eq!(parse_stdout_json(&stdin_out.stdout)["clean"], true);
}
