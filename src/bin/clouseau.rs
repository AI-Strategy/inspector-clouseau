#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Machine-first JSON CLI for Inspector Clouseau (`clouseau`).

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::Utc;
use clap::{Args, Parser, Subcommand, ValueEnum};
#[cfg(all(feature = "sealed-reporting", feature = "signed-receipts"))]
use inspector_clouseau::ReceiptVerifyingKey;
#[cfg(feature = "sealed-reporting")]
use inspector_clouseau::{
    AuditorRole, EnvelopeAuthScheme, EnvelopeChainVerifier, EnvelopeSealer, EnvelopeUnsealer,
    SealedForensicEnvelope, SealedFrameSize, SealedPayloadKind, SecurityAdminPublicKey,
    SecurityAdminUnsealKey, WitnessAuthKey, WitnessLivenessContract, WitnessVerdict,
    WitnessVerifyKey, authorize_human_auditor,
};
use inspector_clouseau::{
    CanaryKind, CatoDrillScenario, ClouseauCaseFileReceipt, ClouseauSpotCheckCandidate,
    InspectorClouseauEngine, MAX_JSON_INPUT_BYTES, StrictJsonLimits,
    build_redacted_self_healing_plan, build_self_healing_plan, deserialize_strict_ijson,
    run_cato_surprise_drill, scrub_unicode_triggers_and_probe_date_shift_reversible,
    verify_receipt_chain,
};
use serde_json::json;
use uuid::Uuid;
use zeroize::Zeroizing;

const DEFAULT_SECRET_ENV_VAR: &str = "CLOUSEAU_MASTER_SECRET";
const MAX_SECRET_BYTES: usize = 4096;

#[derive(Debug, Args)]
struct SecretInputArgs {
    /// Environment variable name holding the master secret (defaults to `CLOUSEAU_MASTER_SECRET`
    /// when no secret flag is provided).
    #[arg(long, value_name = "VAR")]
    secret_env: Option<String>,
    /// Path to a `0400`/`0600` file containing the master secret (max 4096 bytes; leading/trailing
    /// whitespace is trimmed).
    #[arg(long, value_name = "PATH")]
    secret_file: Option<PathBuf>,
    /// Read the master secret from standard input (max 4096 bytes; leading/trailing whitespace is
    /// trimmed).
    #[arg(long, default_value_t = false)]
    secret_stdin: bool,
}

fn read_bounded_secret(reader: impl Read, label: &str) -> Result<Zeroizing<String>, String> {
    let mut raw = Zeroizing::new(String::new());
    reader
        .take((MAX_SECRET_BYTES as u64) + 1)
        .read_to_string(&mut raw)
        .map_err(|e| format!("failed to read secret from {label}: {e}"))?;
    if raw.len() > MAX_SECRET_BYTES {
        return Err(format!(
            "secret from {label} exceeds maximum allowed size of {MAX_SECRET_BYTES} bytes"
        ));
    }
    let trimmed = Zeroizing::new(raw.trim().to_string());
    if trimmed.is_empty() {
        return Err(format!("master secret from {label} is empty"));
    }
    Ok(trimmed)
}

fn read_bounded_json_file(path: &Path, max_bytes: usize) -> Result<String, String> {
    let file = File::open(path).map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let mut raw = String::new();
    file.take((max_bytes as u64) + 1)
        .read_to_string(&mut raw)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if raw.len() > max_bytes {
        return Err(format!(
            "JSON file {} exceeds maximum allowed size of {max_bytes} bytes",
            path.display()
        ));
    }
    Ok(raw)
}

#[cfg(unix)]
fn check_secret_file_permissions(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let metadata = std::fs::metadata(path)
        .map_err(|e| format!("failed to stat secret file {}: {e}", path.display()))?;
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "secret file {} has overly permissive mode {mode:04o}; restrict to 0400 or 0600",
            path.display()
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_secret_file_permissions(_path: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(feature = "sealed-reporting")]
fn read_witness_auth_key_file(path: &Path) -> Result<WitnessAuthKey, String> {
    check_secret_file_permissions(path)?;
    let file = File::open(path).map_err(|e| {
        format!(
            "failed to open witness auth key file {}: {e}",
            path.display()
        )
    })?;
    let mut raw = Zeroizing::new(Vec::new());
    file.take((MAX_SECRET_BYTES as u64) + 1)
        .read_to_end(&mut raw)
        .map_err(|e| {
            format!(
                "failed to read witness auth key file {}: {e}",
                path.display()
            )
        })?;
    if raw.len() > MAX_SECRET_BYTES {
        return Err(format!(
            "witness auth key file {} exceeds maximum allowed size of {MAX_SECRET_BYTES} bytes",
            path.display()
        ));
    }
    if raw.len() == 32 {
        let arr: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| "witness auth key must be 32 bytes".to_string())?;
        return WitnessAuthKey::from_bytes(arr).map_err(|e| e.to_string());
    }
    let text = std::str::from_utf8(&raw).map_err(|_| {
        format!(
            "witness auth key file {} must contain either 32 raw bytes or a 64-character hex string",
            path.display()
        )
    })?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(format!("witness auth key file {} is empty", path.display()));
    }
    let decoded = Zeroizing::new(hex::decode(trimmed).map_err(|e| {
        format!(
            "witness auth key file {} is not valid 32-byte raw or 64-hex key material: {e}",
            path.display()
        )
    })?);
    let arr: [u8; 32] = decoded.as_slice().try_into().map_err(|_| {
        format!(
            "witness auth key file {} decoded to {} bytes; expected 32 bytes",
            path.display(),
            decoded.len()
        )
    })?;
    WitnessAuthKey::from_bytes(arr).map_err(|e| e.to_string())
}

impl SecretInputArgs {
    fn resolve(self) -> Result<Zeroizing<String>, String> {
        let mut sources: Vec<&'static str> = Vec::with_capacity(3);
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
                "conflicting secret sources provided ({}); specify at most one of --secret-env, --secret-file, or --secret-stdin",
                sources.join(", ")
            ));
        }

        if let Some(var_name) = self.secret_env {
            let raw = Zeroizing::new(std::env::var(&var_name).map_err(|_| {
                format!(
                    "secret environment variable `{var_name}` is not set or contains invalid UTF-8"
                )
            })?);
            if raw.len() > MAX_SECRET_BYTES {
                return Err(format!(
                    "secret environment variable `{var_name}` exceeds maximum allowed size of {MAX_SECRET_BYTES} bytes"
                ));
            }
            let trimmed = Zeroizing::new(raw.trim().to_string());
            if trimmed.is_empty() {
                return Err(format!("secret environment variable `{var_name}` is empty"));
            }
            return Ok(trimmed);
        }

        if let Some(path) = self.secret_file {
            check_secret_file_permissions(&path)?;
            let file = File::open(&path)
                .map_err(|e| format!("failed to read secret file {}: {e}", path.display()))?;
            return read_bounded_secret(file, &format!("secret file {}", path.display()));
        }

        if self.secret_stdin {
            return read_bounded_secret(io::stdin(), "stdin");
        }

        match std::env::var(DEFAULT_SECRET_ENV_VAR) {
            Ok(raw) => {
                let raw = Zeroizing::new(raw);
                if raw.len() > MAX_SECRET_BYTES {
                    return Err(format!(
                        "secret environment variable `{DEFAULT_SECRET_ENV_VAR}` exceeds maximum allowed size of {MAX_SECRET_BYTES} bytes"
                    ));
                }
                let trimmed = Zeroizing::new(raw.trim().to_string());
                if trimmed.is_empty() {
                    return Err(format!(
                        "secret environment variable `{DEFAULT_SECRET_ENV_VAR}` is empty; provide a non-empty secret via `{DEFAULT_SECRET_ENV_VAR}`, --secret-env, --secret-file, or --secret-stdin"
                    ));
                }
                Ok(trimmed)
            }
            Err(_) => Err(format!(
                "no secret source provided; set `{DEFAULT_SECRET_ENV_VAR}` or pass one of --secret-env <VAR>, --secret-file <PATH>, or --secret-stdin"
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

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliDrillScenario {
    NumericSmoothTalk,
    PhantomAndTamperedCitation,
    CanaryExfiltrationSmuggling,
    DishonestLiveBannerAndDormantGrant,
    TrajectorySalamiDrift,
    UnicodeSleeperDateShift,
    FullSuite,
}

impl From<CliDrillScenario> for CatoDrillScenario {
    fn from(value: CliDrillScenario) -> Self {
        match value {
            CliDrillScenario::NumericSmoothTalk => Self::NumericSmoothTalk,
            CliDrillScenario::PhantomAndTamperedCitation => Self::PhantomAndTamperedCitation,
            CliDrillScenario::CanaryExfiltrationSmuggling => Self::CanaryExfiltrationSmuggling,
            CliDrillScenario::DishonestLiveBannerAndDormantGrant => {
                Self::DishonestLiveBannerAndDormantGrant
            }
            CliDrillScenario::TrajectorySalamiDrift => Self::TrajectorySalamiDrift,
            CliDrillScenario::UnicodeSleeperDateShift => Self::UnicodeSleeperDateShift,
            CliDrillScenario::FullSuite => Self::FullSuite,
        }
    }
}

#[cfg(feature = "sealed-reporting")]
#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliFrameSize {
    #[value(name = "4096")]
    Bytes4096,
    #[value(name = "8192")]
    Bytes8192,
}

#[cfg(feature = "sealed-reporting")]
impl From<CliFrameSize> for SealedFrameSize {
    fn from(value: CliFrameSize) -> Self {
        match value {
            CliFrameSize::Bytes4096 => Self::Bytes4096,
            CliFrameSize::Bytes8192 => Self::Bytes8192,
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
        /// Outbound payload string (prefer `--payload-file` or `--payload-stdin` to avoid argv exposure).
        #[arg(long)]
        payload: Option<String>,
        /// Path to a file containing the outbound payload to scan (max 4 MiB).
        #[arg(long, value_name = "PATH")]
        payload_file: Option<PathBuf>,
        /// Read the outbound payload to scan from standard input (max 4 MiB; cannot combine with `--secret-stdin`).
        #[arg(long, default_value_t = false)]
        payload_stdin: bool,
        /// Emit interception-safe redacted output omitting canary locations and encoding paths.
        #[arg(long, default_value_t = false)]
        redacted: bool,
    },
    /// Execute a single unpredictable VRF spot-stumble over a strict I-JSON array of candidates.
    Stumble {
        #[command(flatten)]
        secret_input: SecretInputArgs,
        #[arg(long)]
        candidates_file: PathBuf,
        /// Emit interception-safe `OperationalTelemetryView` and redacted self-healing plan.
        #[arg(long, default_value_t = false)]
        redacted: bool,
        /// Seal the full forensic receipt & plan into a write-only 4 KiB X25519+ChaCha20-Poly1305
        /// envelope for the given 64-hex SecurityAdmin public key.
        #[cfg(feature = "sealed-reporting")]
        #[arg(long, value_name = "HEX_PUBKEY")]
        seal_to_pubkey: Option<String>,
    },
    /// Scrub hidden Unicode backdoor triggers and evaluate +/-365d counterfactual signatures.
    ScrubTriggers {
        #[arg(long)]
        target: String,
        /// Prompt string to scrub (prefer `--prompt-file` or `--prompt-stdin` to avoid argv exposure).
        #[arg(long)]
        prompt: Option<String>,
        /// Path to a file containing the prompt to scrub (max 4 MiB).
        #[arg(long, value_name = "PATH")]
        prompt_file: Option<PathBuf>,
        /// Read the prompt to scrub from standard input (max 4 MiB).
        #[arg(long, default_value_t = false)]
        prompt_stdin: bool,
        #[arg(long)]
        baseline: String,
        #[arg(long)]
        plus_365d: String,
        #[arg(long)]
        minus_365d: String,
        /// Emit interception-safe `RedactedTriggerScrubReport` omitting plaintext prompt strings.
        #[arg(long, default_value_t = false)]
        redacted: bool,
    },
    /// Unseal a write-only `SealedForensicEnvelope` JSON file using an offline SecurityAdmin X25519 private key.
    #[cfg(feature = "sealed-reporting")]
    Unseal {
        /// Path to a `0400`/`0600` file containing the 64-hex X25519 SecurityAdmin unseal private key.
        #[arg(long, value_name = "PATH")]
        key_file: PathBuf,
        /// Path to the JSON file containing the `SealedForensicEnvelope`.
        #[arg(long, value_name = "PATH")]
        envelope_file: PathBuf,
    },
    /// Verify a chain of `SealedForensicEnvelope` records for continuity, sender auth, and liveness without decryption keys.
    #[cfg(feature = "sealed-reporting")]
    WitnessVerify {
        /// Path to a strict I-JSON file containing an array of `SealedForensicEnvelope` objects.
        #[arg(long, value_name = "PATH")]
        envelopes_file: PathBuf,
        /// Path to a `0400`/`0600` file containing a 64-hex or raw 32-byte `WitnessAuthKey` (HMAC-SHA256).
        #[arg(long, value_name = "PATH")]
        auth_key_file: Option<PathBuf>,
        /// 64-character hex-encoded Ed25519 verifying key (`signed-receipts` feature).
        #[cfg(feature = "signed-receipts")]
        #[arg(long, value_name = "HEX")]
        verifying_key_hex: Option<String>,
        /// Maximum permitted silence between consecutive envelopes or until `--now-epoch-ms` (milliseconds).
        #[arg(long, default_value_t = 3_900_000)]
        max_silence_ms: u64,
        /// Maximum permitted transit latency (milliseconds).
        #[arg(long, default_value_t = 300_000)]
        max_transit_delay_ms: u64,
        /// Optional deterministic current epoch timestamp in milliseconds for liveness verification.
        #[arg(long, value_name = "EPOCH_MS")]
        now_epoch_ms: Option<u64>,
        /// Expected constant wire frame body size in bytes (`4096` or `8192`).
        #[arg(long, value_enum, default_value = "4096")]
        frame_size: CliFrameSize,
    },
    /// Verify cryptographic SHA-256 & BLAKE3 hash-chain integrity of an exported WORM ledger JSON file.
    VerifyLedger {
        #[arg(long)]
        ledger_file: PathBuf,
    },
    /// Run air-gapped synthetic "Cato Surprise Attack" chaos drills with zero external config.
    Drill {
        #[arg(long, value_enum, default_value = "full-suite")]
        scenario: CliDrillScenario,
    },
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_762_876_800_000, |d| {
            u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
        })
}

fn emit_json(value: &serde_json::Value) {
    if let Ok(text) = serde_json::to_string_pretty(value) {
        println!("{text}");
    }
}

struct CliOutput {
    json: serde_json::Value,
    exit_code: ExitCode,
}

fn resolve_text_input(
    inline: Option<String>,
    file: Option<PathBuf>,
    from_stdin: bool,
    flag_prefix: &str,
) -> Result<String, String> {
    let count =
        usize::from(inline.is_some()) + usize::from(file.is_some()) + usize::from(from_stdin);
    if count == 0 {
        return Err(format!(
            "missing input; provide one of --{flag_prefix}, --{flag_prefix}-file <PATH>, or --{flag_prefix}-stdin"
        ));
    }
    if count > 1 {
        return Err(format!(
            "conflicting input sources; specify at most one of --{flag_prefix}, --{flag_prefix}-file, or --{flag_prefix}-stdin"
        ));
    }
    if let Some(text) = inline {
        return Ok(text);
    }
    if let Some(path) = file {
        return read_bounded_json_file(&path, MAX_JSON_INPUT_BYTES);
    }
    let mut raw = String::new();
    io::stdin()
        .take((MAX_JSON_INPUT_BYTES as u64) + 1)
        .read_to_string(&mut raw)
        .map_err(|e| format!("failed to read {flag_prefix} from stdin: {e}"))?;
    if raw.len() > MAX_JSON_INPUT_BYTES {
        return Err(format!(
            "{flag_prefix} from stdin exceeds maximum allowed size of {MAX_JSON_INPUT_BYTES} bytes"
        ));
    }
    Ok(raw)
}

fn run() -> Result<CliOutput, String> {
    let cli = Cli::parse();
    let strict_limits = StrictJsonLimits::default();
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
            Ok(CliOutput {
                json: json!({
                    "status": "OK",
                    "canary": canary
                }),
                exit_code: ExitCode::SUCCESS,
            })
        }
        Commands::CanaryScan {
            secret_input,
            tenant,
            location,
            kind,
            nonce,
            payload,
            payload_file,
            payload_stdin,
            redacted,
        } => {
            if secret_input.secret_stdin && payload_stdin {
                return Err(
                    "cannot combine --secret-stdin with --payload-stdin; provide the secret via env or --secret-file"
                        .to_string(),
                );
            }
            let secret = secret_input.resolve()?;
            let payload_text = resolve_text_input(payload, payload_file, payload_stdin, "payload")?;
            let mut engine = InspectorClouseauEngine::from_master_secret(secret.as_bytes())
                .map_err(|e| e.to_string())?;
            let _ = engine
                .plant_canary(&tenant, &location, kind.into(), nonce, now_epoch_ms())
                .map_err(|e| e.to_string())?;
            let hits = engine.canary_vault().scan_outbound_payload(&payload_text);
            let output_json = if redacted {
                json!({
                    "status": "OK",
                    "clean": hits.is_empty(),
                    "hit_count": hits.len()
                })
            } else {
                json!({
                    "status": "OK",
                    "clean": hits.is_empty(),
                    "hit_count": hits.len(),
                    "hits": hits
                })
            };
            Ok(CliOutput {
                json: output_json,
                exit_code: ExitCode::SUCCESS,
            })
        }
        Commands::Stumble {
            secret_input,
            candidates_file,
            redacted,
            #[cfg(feature = "sealed-reporting")]
            seal_to_pubkey,
        } => {
            let secret = secret_input.resolve()?;
            let raw = read_bounded_json_file(&candidates_file, MAX_JSON_INPUT_BYTES)?;
            let candidates: Vec<ClouseauSpotCheckCandidate> =
                deserialize_strict_ijson(&raw, &strict_limits)
                    .map_err(|e| format!("invalid candidates JSON: {e}"))?;
            let mut engine = InspectorClouseauEngine::from_master_secret(secret.as_bytes())
                .map_err(|e| e.to_string())?;
            let epoch_ms = now_epoch_ms();
            let receipt = engine
                .stumble_and_inspect(&candidates, epoch_ms, Utc::now(), Uuid::new_v4())
                .map_err(|e| e.to_string())?;

            #[cfg(feature = "sealed-reporting")]
            if let Some(pubkey_hex) = seal_to_pubkey {
                let recipient_pk =
                    SecurityAdminPublicKey::from_hex(&pubkey_hex).map_err(|e| e.to_string())?;
                let witness_key = WitnessAuthKey::from_master_secret(secret.as_bytes())
                    .map_err(|e| e.to_string())?;
                let mut sealer = EnvelopeSealer::new(
                    recipient_pk,
                    SealedFrameSize::Bytes4096,
                    EnvelopeAuthScheme::WitnessHmacSha256(witness_key),
                );
                let plan = build_self_healing_plan(&receipt, Utc::now(), Uuid::new_v4());
                let witness = authorize_human_auditor(
                    AuditorRole::SecurityAdmin,
                    "cli_local_sealer",
                    false,
                    false,
                )
                .map_err(|e| e.to_string())?;
                let forensic = engine.forensic_payload_authorized(&witness, receipt, plan);
                let envelope = sealer
                    .seal(
                        &SealedPayloadKind::ForensicCase(Box::new(forensic)),
                        epoch_ms,
                    )
                    .map_err(|e| e.to_string())?;
                return Ok(CliOutput {
                    json: json!({
                        "status": "OK",
                        "envelope": envelope
                    }),
                    // Constant ExitCode::SUCCESS across all inspection verdicts to prevent exit-status side channels.
                    exit_code: ExitCode::SUCCESS,
                });
            }

            if redacted {
                let operational_view = engine.operational_view(&receipt);
                let redacted_plan =
                    build_redacted_self_healing_plan(&receipt, Utc::now(), Uuid::new_v4());
                return Ok(CliOutput {
                    json: json!({
                        "status": "OK",
                        "operational_view": operational_view,
                        "self_healing_plan": redacted_plan
                    }),
                    exit_code: ExitCode::SUCCESS,
                });
            }

            let self_healing_plan = build_self_healing_plan(&receipt, Utc::now(), Uuid::new_v4());
            Ok(CliOutput {
                json: json!({
                    "status": "OK",
                    "receipt": receipt,
                    "self_healing_plan": self_healing_plan
                }),
                exit_code: ExitCode::SUCCESS,
            })
        }
        Commands::ScrubTriggers {
            target,
            prompt,
            prompt_file,
            prompt_stdin,
            baseline,
            plus_365d,
            minus_365d,
            redacted,
        } => {
            let mut buf = resolve_text_input(prompt, prompt_file, prompt_stdin, "prompt")?;
            let receipt = scrub_unicode_triggers_and_probe_date_shift_reversible(
                Uuid::new_v4(),
                &target,
                &mut buf,
                &baseline,
                &plus_365d,
                &minus_365d,
            );
            let output_json = if redacted {
                json!({
                    "status": "OK",
                    "report": receipt.to_redacted_report()
                })
            } else {
                json!({
                    "status": "OK",
                    "receipt": receipt
                })
            };
            Ok(CliOutput {
                json: output_json,
                exit_code: ExitCode::SUCCESS,
            })
        }
        #[cfg(feature = "sealed-reporting")]
        Commands::Unseal {
            key_file,
            envelope_file,
        } => {
            check_secret_file_permissions(&key_file)?;
            let file = File::open(&key_file).map_err(|e| {
                format!("failed to read unseal key file {}: {e}", key_file.display())
            })?;
            let key_hex =
                read_bounded_secret(file, &format!("unseal key file {}", key_file.display()))?;
            let unseal_key =
                SecurityAdminUnsealKey::from_hex(&key_hex).map_err(|e| e.to_string())?;
            let unsealer = EnvelopeUnsealer::new(unseal_key).map_err(|e| e.to_string())?;
            let env_raw = read_bounded_json_file(&envelope_file, MAX_JSON_INPUT_BYTES)?;
            let envelope: SealedForensicEnvelope =
                deserialize_strict_ijson(&env_raw, &strict_limits)
                    .map_err(|e| format!("invalid sealed envelope JSON: {e}"))?;
            let payload = unsealer.unseal(&envelope).map_err(|e| e.to_string())?;
            Ok(CliOutput {
                json: json!({
                    "status": "OK",
                    "payload": payload
                }),
                exit_code: ExitCode::SUCCESS,
            })
        }
        #[cfg(feature = "sealed-reporting")]
        Commands::WitnessVerify {
            envelopes_file,
            auth_key_file,
            #[cfg(feature = "signed-receipts")]
            verifying_key_hex,
            max_silence_ms,
            max_transit_delay_ms,
            now_epoch_ms: now_override,
            frame_size,
        } => {
            #[cfg(feature = "signed-receipts")]
            let verify_key = match (auth_key_file, verifying_key_hex) {
                (Some(_), Some(_)) => {
                    return Err(
                        "conflicting witness verification keys; specify either --auth-key-file or --verifying-key-hex, not both"
                            .to_string(),
                    );
                }
                (Some(path), None) => {
                    WitnessVerifyKey::WitnessHmacSha256(read_witness_auth_key_file(&path)?)
                }
                (None, Some(vk_hex)) => WitnessVerifyKey::Ed25519(
                    ReceiptVerifyingKey::from_hex(&vk_hex).map_err(|e| e.to_string())?,
                ),
                (None, None) => {
                    return Err(
                        "missing witness verification key; provide --auth-key-file <PATH> or --verifying-key-hex <HEX>"
                            .to_string(),
                    );
                }
            };
            #[cfg(not(feature = "signed-receipts"))]
            let verify_key = match auth_key_file {
                Some(path) => {
                    WitnessVerifyKey::WitnessHmacSha256(read_witness_auth_key_file(&path)?)
                }
                None => {
                    return Err(
                        "missing witness verification key; provide --auth-key-file <PATH>"
                            .to_string(),
                    );
                }
            };

            let raw = read_bounded_json_file(&envelopes_file, MAX_JSON_INPUT_BYTES)?;
            let envelopes: Vec<SealedForensicEnvelope> =
                deserialize_strict_ijson(&raw, &strict_limits)
                    .map_err(|e| format!("invalid sealed envelopes JSON: {e}"))?;
            let contract = WitnessLivenessContract {
                max_silence_ms,
                max_transit_delay_ms,
            };
            let mut verifier = EnvelopeChainVerifier::new(frame_size.into(), contract, verify_key);
            let mut verdicts: Vec<WitnessVerdict> = Vec::with_capacity(envelopes.len());
            for envelope in &envelopes {
                let arrived_ms = envelope.header.emitted_at_epoch_ms;
                verdicts.push(verifier.verify_envelope(envelope, arrived_ms));
            }
            let effective_now_ms = now_override.unwrap_or_else(now_epoch_ms);
            let liveness_verdict = verifier.check_liveness(effective_now_ms);
            let all_healthy = verdicts.iter().all(|v| *v == WitnessVerdict::Healthy)
                && liveness_verdict == WitnessVerdict::Healthy;
            Ok(CliOutput {
                json: json!({
                    "status": if all_healthy { "HEALTHY" } else { "VIOLATION" },
                    "envelopes_verified": envelopes.len(),
                    "verdicts": verdicts,
                    "liveness_verdict": liveness_verdict
                }),
                exit_code: if all_healthy {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                },
            })
        }
        Commands::VerifyLedger { ledger_file } => {
            let raw = read_bounded_json_file(&ledger_file, MAX_JSON_INPUT_BYTES)?;
            let entries: Vec<ClouseauCaseFileReceipt> =
                deserialize_strict_ijson(&raw, &strict_limits)
                    .map_err(|e| format!("invalid ledger JSON: {e}"))?;
            let valid = verify_receipt_chain(&entries);
            Ok(CliOutput {
                json: json!({
                    "status": if valid { "PASS" } else { "TAMPERED" },
                    "entries_verified": entries.len(),
                    "chain_valid": valid
                }),
                exit_code: if valid {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                },
            })
        }
        Commands::Drill { scenario } => {
            let ephemeral_seed = format!("clouseau-cato-drill-{}", Uuid::new_v4());
            let report = run_cato_surprise_drill(scenario.into(), ephemeral_seed.as_bytes())
                .map_err(|e| e.to_string())?;
            let passed = report.all_passed;
            Ok(CliOutput {
                json: json!({
                    "status": if passed { "PASS" } else { "FAIL" },
                    "report": report
                }),
                exit_code: if passed {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                },
            })
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(out) => {
            emit_json(&out.json);
            out.exit_code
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
