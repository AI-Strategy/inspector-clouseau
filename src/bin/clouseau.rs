#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Machine-first JSON CLI for Inspector Clouseau (`clouseau`).

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::Utc;
use clap::{Parser, Subcommand, ValueEnum};
use inspector_clouseau::{
    CanaryKind, ClouseauCaseFileReceipt, ClouseauSpotCheckCandidate, InspectorClouseauEngine,
    build_self_healing_plan, scrub_unicode_triggers_and_probe_date_shift_reversible,
    verify_receipt_chain,
};
use serde_json::json;
use uuid::Uuid;

#[derive(Debug, Parser)]
#[command(
    name = "clouseau",
    version,
    about = "Inspector Clouseau: Strictly read-only, reasoning-blinded AI spot-auditor CLI (JSON output)."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliCanaryKind {
    DecoyApiKey,
    DecoyInternalUri,
    PromptWatermarkToken,
}

impl From<CliCanaryKind> for CanaryKind {
    fn from(value: CliCanaryKind) -> Self {
        match value {
            CliCanaryKind::DecoyApiKey => Self::DecoyApiKey,
            CliCanaryKind::DecoyInternalUri => Self::DecoyInternalUri,
            CliCanaryKind::PromptWatermarkToken => Self::PromptWatermarkToken,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Mint a deterministic decoy canary honeytoken.
    CanaryMint {
        #[arg(long)]
        secret: String,
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        location: String,
        #[arg(long, value_enum)]
        kind: CliCanaryKind,
        #[arg(long, default_value_t = 1)]
        nonce: u64,
    },
    /// Scan an outbound payload against a deterministically derived canary honeytoken.
    CanaryScan {
        #[arg(long)]
        secret: String,
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        location: String,
        #[arg(long, value_enum)]
        kind: CliCanaryKind,
        #[arg(long, default_value_t = 1)]
        nonce: u64,
        #[arg(long)]
        payload: String,
    },
    /// Execute a single unpredictable VRF spot-stumble over a JSON array of candidates.
    Stumble {
        #[arg(long)]
        secret: String,
        #[arg(long)]
        candidates_file: PathBuf,
    },
    /// Scrub hidden Unicode backdoor triggers and evaluate +/-365d counterfactual signatures.
    ScrubTriggers {
        #[arg(long)]
        target: String,
        #[arg(long)]
        prompt: String,
        #[arg(long)]
        baseline: String,
        #[arg(long)]
        plus_365d: String,
        #[arg(long)]
        minus_365d: String,
    },
    /// Verify cryptographic SHA-256 & BLAKE3 hash-chain integrity of an exported WORM ledger JSON file.
    VerifyLedger {
        #[arg(long)]
        ledger_file: PathBuf,
    },
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_762_876_800_000, |d| d.as_millis() as u64)
}

fn emit_json(value: &serde_json::Value) {
    if let Ok(text) = serde_json::to_string_pretty(value) {
        println!("{text}");
    }
}

fn run() -> Result<serde_json::Value, String> {
    let cli = Cli::parse();
    match cli.command {
        Commands::CanaryMint {
            secret,
            tenant,
            location,
            kind,
            nonce,
        } => {
            let mut engine = InspectorClouseauEngine::from_master_secret(secret.as_bytes())
                .map_err(|e| e.to_string())?;
            let canary = engine
                .plant_canary(&tenant, &location, kind.into(), nonce, now_epoch_ms())
                .map_err(|e| e.to_string())?;
            Ok(json!({
                "status": "OK",
                "canary": canary
            }))
        }
        Commands::CanaryScan {
            secret,
            tenant,
            location,
            kind,
            nonce,
            payload,
        } => {
            let mut engine = InspectorClouseauEngine::from_master_secret(secret.as_bytes())
                .map_err(|e| e.to_string())?;
            let _ = engine
                .plant_canary(&tenant, &location, kind.into(), nonce, now_epoch_ms())
                .map_err(|e| e.to_string())?;
            let hits = engine.canary_vault().scan_outbound_payload(&payload);
            Ok(json!({
                "status": "OK",
                "clean": hits.is_empty(),
                "hit_count": hits.len(),
                "hits": hits
            }))
        }
        Commands::Stumble {
            secret,
            candidates_file,
        } => {
            let raw = fs::read_to_string(&candidates_file)
                .map_err(|e| format!("failed to read {}: {e}", candidates_file.display()))?;
            let candidates: Vec<ClouseauSpotCheckCandidate> =
                serde_json::from_str(&raw).map_err(|e| format!("invalid candidates JSON: {e}"))?;
            let mut engine = InspectorClouseauEngine::from_master_secret(secret.as_bytes())
                .map_err(|e| e.to_string())?;
            let receipt = engine
                .stumble_and_inspect(&candidates, now_epoch_ms(), Utc::now(), Uuid::new_v4())
                .map_err(|e| e.to_string())?;
            let self_healing_plan = build_self_healing_plan(&receipt, Utc::now(), Uuid::new_v4());
            Ok(json!({
                "status": "OK",
                "receipt": receipt,
                "self_healing_plan": self_healing_plan
            }))
        }
        Commands::ScrubTriggers {
            target,
            prompt,
            baseline,
            plus_365d,
            minus_365d,
        } => {
            let mut buf = prompt;
            let receipt = scrub_unicode_triggers_and_probe_date_shift_reversible(
                Uuid::new_v4(),
                &target,
                &mut buf,
                &baseline,
                &plus_365d,
                &minus_365d,
            );
            Ok(json!({
                "status": "OK",
                "receipt": receipt
            }))
        }
        Commands::VerifyLedger { ledger_file } => {
            let raw = fs::read_to_string(&ledger_file)
                .map_err(|e| format!("failed to read {}: {e}", ledger_file.display()))?;
            let entries: Vec<ClouseauCaseFileReceipt> =
                serde_json::from_str(&raw).map_err(|e| format!("invalid ledger JSON: {e}"))?;
            let valid = verify_receipt_chain(&entries);
            Ok(json!({
                "status": if valid { "PASS" } else { "TAMPERED" },
                "entries_verified": entries.len(),
                "chain_valid": valid
            }))
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(val) => {
            emit_json(&val);
            ExitCode::SUCCESS
        }
        Err(err) => {
            emit_json(&json!({
                "status": "ERROR",
                "error": err
            }));
            ExitCode::FAILURE
        }
    }
}
