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
    assert!(tamper_output.status.success());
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
fn deprecated_secret_flag_warns_on_stderr_and_keeps_stdout_pure_json() {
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
        .expect("failed to run clouseau with deprecated --secret");

    assert!(output.status.success());
    let json = parse_stdout_json(&output.stdout);
    assert_eq!(json["status"], "OK");
    assert!(json["canary"]["token_value"].as_str().is_some());

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("deprecated"),
        "expected deprecation warning on stderr, got: {stderr}"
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
