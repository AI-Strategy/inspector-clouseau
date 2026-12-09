#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Machine-first JSON CLI for Inspector Clouseau (`clouseau`).

use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::Utc;
use clap::{Args, Parser, Subcommand, ValueEnum};
use inspector_clouseau::{
    CanaryKind, ClouseauCaseFileReceipt, ClouseauSpotCheckCandidate, InspectorClouseauEngine,
    build_self_healing_plan, scrub_unicode_triggers_and_probe_date_shift_reversible,
    verify_receipt_chain,
};
use serde_json::json;
use uuid::Uuid;
use zeroize::Zeroizing;

const DEFAULT_SECRET_ENV_VAR: &str = "CLOUSEAU_MASTER_SECRET";

#[derive(Debug, Args)]
struct SecretInputArgs {
    /// [DEPRECATED] Raw master secret on the command line (visible in process listings).
    /// Prefer `--secret-env`, `--secret-file`, `--secret-stdin`, or `CLOUSEAU_MASTER_SECRET`.
    #[arg(long)]
    secret: Option<String>,
    /// Environment variable name holding the master secret (defaults to `CLOUSEAU_MASTER_SECRET`
    /// when no secret flag is provided).
    #[arg(long, value_name = "VAR")]
    secret_env: Option<String>,
    /// Path to a file containing the master secret (leading/trailing whitespace is trimmed).
    #[arg(long, value_name = "PATH")]
    secret_file: Option<PathBuf>,
    /// Read the master secret from standard input (leading/trailing whitespace is trimmed).
    #[arg(long, default_value_t = false)]
    secret_stdin: bool,
}

impl SecretInputArgs {
    fn resolve(self) -> Result<Zeroizing<String>, String> {
        let mut sources: Vec<&'static str> = Vec::with_capacity(4);
        if self.secret.is_some() {
            sources.push("--secret");
        }
        if self.secret_env.is_some() {
            sources.push("--secret-env");
        }
        if self.secret_file.is_some() {
            sources.push("--secret-file");
        }
        if self.secret_stdin {
            sources.push("--secret-stdin");
        }
        if sources.len() > 1 {
            return Err(format!(
                "conflicting secret sources provided ({}); specify at most one of --secret, --secret-env, --secret-file, or --secret-stdin",
                sources.join(", ")
            ));
        }

        if let Some(raw) = self.secret {
            eprintln!(
                "warning: `--secret` exposes the master secret in process listings and is deprecated; use `--secret-env`, `--secret-file`, `--secret-stdin`, or `{DEFAULT_SECRET_ENV_VAR}` instead"
            );
            let secret = Zeroizing::new(raw);
            if secret.is_empty() {
                return Err("master secret provided via --secret is empty".to_string());
            }
            return Ok(secret);
        }

        if let Some(var_name) = self.secret_env {
            let raw = Zeroizing::new(std::env::var(&var_name).map_err(|_| {
                format!(
                    "secret environment variable `{var_name}` is not set or contains invalid UTF-8"
                )
            })?);
            let trimmed = Zeroizing::new(raw.trim().to_string());
            if trimmed.is_empty() {
                return Err(format!("secret environment variable `{var_name}` is empty"));
            }
            return Ok(trimmed);
        }

        if let Some(path) = self.secret_file {
            let raw = Zeroizing::new(
                fs::read_to_string(&path)
                    .map_err(|e| format!("failed to read secret file {}: {e}", path.display()))?,
            );
            let trimmed = Zeroizing::new(raw.trim().to_string());
            if trimmed.is_empty() {
                return Err(format!("secret file {} is empty", path.display()));
            }
            return Ok(trimmed);
        }

        if self.secret_stdin {
            let mut raw = Zeroizing::new(String::new());
            io::stdin()
                .read_to_string(&mut raw)
                .map_err(|e| format!("failed to read secret from stdin: {e}"))?;
            let trimmed = Zeroizing::new(raw.trim().to_string());
            if trimmed.is_empty() {
                return Err("master secret read from stdin is empty".to_string());
            }
            return Ok(trimmed);
        }

        match std::env::var(DEFAULT_SECRET_ENV_VAR) {
            Ok(raw) => {
                let raw = Zeroizing::new(raw);
                let trimmed = Zeroizing::new(raw.trim().to_string());
                if trimmed.is_empty() {
                    return Err(format!(
                        "secret environment variable `{DEFAULT_SECRET_ENV_VAR}` is empty; provide a non-empty secret via `{DEFAULT_SECRET_ENV_VAR}`, --secret-env, --secret-file, or --secret-stdin"
                    ));
                }
                Ok(trimmed)
            }
            Err(_) => Err(format!(
                "no secret source provided; set `{DEFAULT_SECRET_ENV_VAR}` or pass one of --secret-env <VAR>, --secret-file <PATH>, --secret-stdin, or (deprecated) --secret <SECRET>"
            )),
        }
    }
}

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
        #[command(flatten)]
        secret_input: SecretInputArgs,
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
        #[command(flatten)]
        secret_input: SecretInputArgs,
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
        #[command(flatten)]
        secret_input: SecretInputArgs,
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
            secret_input,
            tenant,
            location,
            kind,
            nonce,
        } => {
            let secret = secret_input.resolve()?;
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
            secret_input,
            tenant,
            location,
            kind,
            nonce,
            payload,
        } => {
            let secret = secret_input.resolve()?;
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
            secret_input,
            candidates_file,
        } => {
            let secret = secret_input.resolve()?;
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
