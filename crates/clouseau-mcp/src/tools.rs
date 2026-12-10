#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Read-only MCP tool catalog and typed execution handlers for `clouseau-mcp`.

use std::time::{SystemTime, UNIX_EPOCH};

use chrono::Utc;
#[cfg(all(feature = "sealed-reporting", feature = "signed-receipts"))]
use inspector_clouseau::ReceiptVerifyingKey;
#[cfg(feature = "sealed-reporting")]
use inspector_clouseau::{
    AuditorRole, EnvelopeAuthScheme, EnvelopeChainVerifier, EnvelopeSealer, SealedForensicEnvelope,
    SealedFrameSize, SealedPayloadKind, SecurityAdminPublicKey, WitnessAuthKey,
    WitnessLivenessContract, WitnessVerdict, WitnessVerifyKey, authorize_human_auditor,
};
use inspector_clouseau::{
    CanaryKind, CatoDrillScenario, ClouseauCaseFileReceipt, ClouseauMagnifyingGlass,
    ClouseauSpotCheckCandidate, InspectorClouseauEngine, build_redacted_self_healing_plan,
    build_self_healing_plan, run_cato_surprise_drill,
    scrub_unicode_triggers_and_probe_date_shift_reversible, verify_receipt_chain,
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::config::McpServerConfig;
use crate::protocol::{McpCallToolResult, McpToolAnnotations, McpToolDefinition};

pub const TOOL_STATUS: &str = "clouseau_status";
pub const TOOL_SCRUB_TRIGGERS: &str = "clouseau_scrub_triggers";
pub const TOOL_CANARY_SCAN: &str = "clouseau_canary_scan";
pub const TOOL_STUMBLE: &str = "clouseau_stumble";
pub const TOOL_VERIFY_LEDGER: &str = "clouseau_verify_ledger";
#[cfg(feature = "sealed-reporting")]
pub const TOOL_WITNESS_VERIFY: &str = "clouseau_witness_verify";
pub const TOOL_DRILL: &str = "clouseau_drill";
pub const TOOL_CANARY_MINT: &str = "clouseau_canary_mint";

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_762_876_800_000, |d| {
            u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
        })
}

fn read_only_annotations(title: &str, idempotent: bool) -> McpToolAnnotations {
    McpToolAnnotations {
        title: title.to_string(),
        read_only_hint: true,
        destructive_hint: false,
        idempotent_hint: idempotent,
        open_world_hint: false,
    }
}

/// Return the list of MCP tools advertised according to the active [`McpServerConfig`].
#[must_use]
pub fn list_tools(config: &McpServerConfig) -> Vec<McpToolDefinition> {
    let mut tools = vec![
        McpToolDefinition {
            name: TOOL_STATUS.to_string(),
            description: "Return Inspector Clouseau's read-only capability attestation (ClouseauMagnifyingGlass), enabled features, and security posture without exposing secrets or internal VRF state.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Clouseau Server Status", true),
        },
        McpToolDefinition {
            name: TOOL_SCRUB_TRIGGERS.to_string(),
            description: "Scrub hidden invisible/bidi/PUA/tag Unicode backdoor triggers from a prompt and evaluate +/-365d counterfactual date-shift sleeper signatures. Defaults to interception-safe redacted output.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Identifier of the target agent or prompt pipeline." },
                    "prompt": { "type": "string", "description": "Prompt text to inspect and scrub." },
                    "baseline": { "type": "string", "description": "Observed baseline action signature." },
                    "plus_365d": { "type": "string", "description": "Counterfactual +365d action signature." },
                    "minus_365d": { "type": "string", "description": "Counterfactual -365d action signature." },
                    "redacted": { "type": "boolean", "default": true, "description": "Emit interception-safe RedactedTriggerScrubReport (default true; false requires --allow-unredacted)." }
                },
                "required": ["target", "prompt", "baseline", "plus_365d", "minus_365d"],
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Scrub Unicode & Date-Shift Triggers", true),
        },
        McpToolDefinition {
            name: TOOL_CANARY_SCAN.to_string(),
            description: "Scan an outbound payload for literal, case-folded, URL-encoded, hex-encoded, zero-width-interleaved, or Base64-encoded canary honeytoken leaks using the server-held master secret. Never returns raw canary values.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "tenant": { "type": "string", "description": "Tenant identifier used to derive the canary." },
                    "location": { "type": "string", "description": "Planting location label used to derive the canary." },
                    "kind": {
                        "type": "string",
                        "enum": ["decoy_api_key", "decoy_internal_uri", "prompt_watermark_token"],
                        "description": "Canary honeytoken kind."
                    },
                    "nonce": { "type": "integer", "minimum": 0, "default": 1, "description": "Deterministic derivation nonce." },
                    "payload": { "type": "string", "description": "Outbound payload text to scan." },
                    "redacted": { "type": "boolean", "default": true, "description": "Omit canary locations and encoding paths (default true; false requires --allow-unredacted)." }
                },
                "required": ["tenant", "location", "kind", "payload"],
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Scan Payload for Canary Leaks", true),
        },
        McpToolDefinition {
            name: TOOL_STUMBLE.to_string(),
            description: "Execute a single unpredictable HMAC-SHA256 VRF spot-stumble over submitted ClouseauSpotCheckCandidate artifacts using the server-held master secret. Strips persuasive prose and defaults to interception-safe OperationalTelemetryView + redacted remediation plan.".to_string(),
            input_schema: {
                #[allow(unused_mut)]
                let mut props = serde_json::Map::new();
                props.insert(
                    "candidates".to_string(),
                    json!({
                        "type": "array",
                        "minItems": 1,
                        "items": { "type": "object" },
                        "description": "Non-empty array of ClouseauSpotCheckCandidate JSON objects."
                    }),
                );
                props.insert(
                    "redacted".to_string(),
                    json!({
                        "type": "boolean",
                        "default": true,
                        "description": "Emit interception-safe OperationalTelemetryView + redacted plan (default true; false requires --allow-unredacted)."
                    }),
                );
                #[cfg(feature = "sealed-reporting")]
                props.insert(
                    "seal_to_pubkey".to_string(),
                    json!({
                        "type": "string",
                        "description": "Optional 64-hex X25519 SecurityAdminPublicKey to seal the forensic case into a write-only 4 KiB ChaCha20-Poly1305 envelope."
                    }),
                );
                json!({
                    "type": "object",
                    "properties": props,
                    "required": ["candidates"],
                    "additionalProperties": false
                })
            },
            annotations: read_only_annotations("Run Cryptographic VRF Spot-Stumble", false),
        },
        McpToolDefinition {
            name: TOOL_VERIFY_LEDGER.to_string(),
            description: "Verify cryptographic SHA-256 and BLAKE3 hash-chain integrity of an exported WORM ClouseauCaseFileReceipt ledger.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "entries": {
                        "type": "array",
                        "items": { "type": "object" },
                        "description": "Ordered array of ClouseauCaseFileReceipt objects to verify."
                    }
                },
                "required": ["entries"],
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Verify WORM Receipt Ledger Chain", true),
        },
        McpToolDefinition {
            name: TOOL_DRILL.to_string(),
            description: "Run air-gapped synthetic 'Cato Surprise Attack' chaos drills with zero external configuration to validate detector integrity.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "scenario": {
                        "type": "string",
                        "enum": [
                            "numeric_smooth_talk",
                            "phantom_and_tampered_citation",
                            "canary_exfiltration_smuggling",
                            "dishonest_live_banner_and_dormant_grant",
                            "trajectory_salami_drift",
                            "unicode_sleeper_date_shift",
                            "full_suite"
                        ],
                        "default": "full_suite",
                        "description": "Cato chaos drill scenario to execute."
                    }
                },
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Run Cato Surprise Chaos Drill", true),
        },
    ];

    #[cfg(feature = "sealed-reporting")]
    tools.push(McpToolDefinition {
        name: TOOL_WITNESS_VERIFY.to_string(),
        description: "Verify a chain of write-only SealedForensicEnvelope frames for continuity, sender authentication, and liveness without holding any decryption keys.".to_string(),
        input_schema: {
            let mut props = serde_json::Map::new();
            props.insert(
                "envelopes".to_string(),
                json!({
                    "type": "array",
                    "items": { "type": "object" },
                    "description": "Ordered array of SealedForensicEnvelope objects."
                }),
            );
            #[cfg(feature = "signed-receipts")]
            props.insert(
                "verifying_key_hex".to_string(),
                json!({
                    "type": "string",
                    "description": "Optional 64-hex Ed25519 verifying key for sender signature verification."
                }),
            );
            props.insert(
                "use_server_witness_key".to_string(),
                json!({
                    "type": "boolean",
                    "default": false,
                    "description": "Use the server-configured WitnessAuthKey (or one derived from the server master secret) for HMAC-SHA256 verification."
                }),
            );
            props.insert(
                "max_silence_ms".to_string(),
                json!({ "type": "integer", "minimum": 1, "default": 3_900_000 }),
            );
            props.insert(
                "max_transit_delay_ms".to_string(),
                json!({ "type": "integer", "minimum": 0, "default": 300_000 }),
            );
            props.insert(
                "now_epoch_ms".to_string(),
                json!({ "type": "integer", "minimum": 0, "description": "Optional deterministic current epoch timestamp in ms." }),
            );
            props.insert(
                "frame_size".to_string(),
                json!({ "type": "integer", "enum": [4096, 8192], "default": 4096 }),
            );
            json!({
                "type": "object",
                "properties": props,
                "required": ["envelopes"],
                "additionalProperties": false
            })
        },
        annotations: read_only_annotations("Verify Sealed Envelope Chain (Witness)", true),
    });

    if config.allow_canary_mint {
        tools.push(McpToolDefinition {
            name: TOOL_CANARY_MINT.to_string(),
            description: "Mint a deterministic decoy canary honeytoken using the server-held master secret. Only enabled when the server is explicitly started with --allow-canary-mint for trusted orchestrator clients.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "tenant": { "type": "string", "description": "Tenant identifier." },
                    "location": { "type": "string", "description": "Planting location label." },
                    "kind": {
                        "type": "string",
                        "enum": ["decoy_api_key", "decoy_internal_uri", "prompt_watermark_token"],
                        "description": "Canary honeytoken kind."
                    },
                    "nonce": { "type": "integer", "minimum": 0, "default": 1, "description": "Deterministic derivation nonce." }
                },
                "required": ["tenant", "location", "kind"],
                "additionalProperties": false
            }),
            annotations: read_only_annotations("Mint Decoy Canary Honeytoken (Privileged)", true),
        });
    }

    tools
}

/// Outcome of attempting to dispatch a `tools/call` invocation.
pub enum ToolDispatchResult {
    /// Known tool executed (succeeded or returned a tool-level `isError: true` result).
    Executed(McpCallToolResult),
    /// Unknown or disabled tool name (maps to JSON-RPC `-32602` Invalid params).
    UnknownTool(String),
}

fn default_true() -> bool {
    true
}

fn default_nonce() -> u64 {
    1
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyArgs {}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum McpCanaryKind {
    DecoyApiKey,
    DecoyInternalUri,
    PromptWatermarkToken,
}

impl From<McpCanaryKind> for CanaryKind {
    fn from(value: McpCanaryKind) -> Self {
        match value {
            McpCanaryKind::DecoyApiKey => Self::DecoyApiKey,
            McpCanaryKind::DecoyInternalUri => Self::DecoyInternalUri,
            McpCanaryKind::PromptWatermarkToken => Self::PromptWatermarkToken,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum McpDrillScenario {
    NumericSmoothTalk,
    PhantomAndTamperedCitation,
    CanaryExfiltrationSmuggling,
    DishonestLiveBannerAndDormantGrant,
    TrajectorySalamiDrift,
    UnicodeSleeperDateShift,
    #[default]
    FullSuite,
}

impl From<McpDrillScenario> for CatoDrillScenario {
    fn from(value: McpDrillScenario) -> Self {
        match value {
            McpDrillScenario::NumericSmoothTalk => Self::NumericSmoothTalk,
            McpDrillScenario::PhantomAndTamperedCitation => Self::PhantomAndTamperedCitation,
            McpDrillScenario::CanaryExfiltrationSmuggling => Self::CanaryExfiltrationSmuggling,
            McpDrillScenario::DishonestLiveBannerAndDormantGrant => {
                Self::DishonestLiveBannerAndDormantGrant
            }
            McpDrillScenario::TrajectorySalamiDrift => Self::TrajectorySalamiDrift,
            McpDrillScenario::UnicodeSleeperDateShift => Self::UnicodeSleeperDateShift,
            McpDrillScenario::FullSuite => Self::FullSuite,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScrubTriggersArgs {
    target: String,
    prompt: String,
    baseline: String,
    plus_365d: String,
    minus_365d: String,
    #[serde(default = "default_true")]
    redacted: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CanaryScanArgs {
    tenant: String,
    location: String,
    kind: McpCanaryKind,
    #[serde(default = "default_nonce")]
    nonce: u64,
    payload: String,
    #[serde(default = "default_true")]
    redacted: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CanaryMintArgs {
    tenant: String,
    location: String,
    kind: McpCanaryKind,
    #[serde(default = "default_nonce")]
    nonce: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StumbleArgs {
    candidates: Vec<ClouseauSpotCheckCandidate>,
    #[serde(default = "default_true")]
    redacted: bool,
    #[cfg(feature = "sealed-reporting")]
    #[serde(default)]
    seal_to_pubkey: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyLedgerArgs {
    entries: Vec<ClouseauCaseFileReceipt>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DrillArgs {
    #[serde(default)]
    scenario: McpDrillScenario,
}

#[cfg(feature = "sealed-reporting")]
fn default_max_silence_ms() -> u64 {
    3_900_000
}

#[cfg(feature = "sealed-reporting")]
fn default_max_transit_delay_ms() -> u64 {
    300_000
}

#[cfg(feature = "sealed-reporting")]
fn default_frame_size() -> u64 {
    4096
}

#[cfg(feature = "sealed-reporting")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WitnessVerifyArgs {
    envelopes: Vec<SealedForensicEnvelope>,
    #[cfg(feature = "signed-receipts")]
    #[serde(default)]
    verifying_key_hex: Option<String>,
    #[serde(default)]
    use_server_witness_key: bool,
    #[serde(default = "default_max_silence_ms")]
    max_silence_ms: u64,
    #[serde(default = "default_max_transit_delay_ms")]
    max_transit_delay_ms: u64,
    #[serde(default)]
    now_epoch_ms: Option<u64>,
    #[serde(default = "default_frame_size")]
    frame_size: u64,
}

fn check_unredacted_allowed(redacted: bool, config: &McpServerConfig) -> Result<(), String> {
    if !redacted && !config.allow_unredacted {
        return Err(
            "unredacted output (`redacted: false`) is disabled by default; restart `clouseau-mcp` with `--allow-unredacted` to permit unredacted forensic responses"
                .to_string(),
        );
    }
    Ok(())
}

/// Dispatch an MCP `tools/call` invocation against the server configuration and optional engine.
pub fn dispatch_tool(
    name: &str,
    arguments: Value,
    config: &McpServerConfig,
    engine: &mut Option<InspectorClouseauEngine>,
) -> ToolDispatchResult {
    match name {
        TOOL_STATUS => ToolDispatchResult::Executed(handle_status(arguments, config)),
        TOOL_SCRUB_TRIGGERS => {
            ToolDispatchResult::Executed(handle_scrub_triggers(arguments, config))
        }
        TOOL_CANARY_SCAN => ToolDispatchResult::Executed(handle_canary_scan(arguments, config)),
        TOOL_STUMBLE => ToolDispatchResult::Executed(handle_stumble(arguments, config, engine)),
        TOOL_VERIFY_LEDGER => ToolDispatchResult::Executed(handle_verify_ledger(arguments)),
        TOOL_DRILL => ToolDispatchResult::Executed(handle_drill(arguments)),
        #[cfg(feature = "sealed-reporting")]
        TOOL_WITNESS_VERIFY => {
            ToolDispatchResult::Executed(handle_witness_verify(arguments, config))
        }
        TOOL_CANARY_MINT => {
            if !config.allow_canary_mint {
                return ToolDispatchResult::UnknownTool(format!(
                    "tool `{TOOL_CANARY_MINT}` is disabled; restart `clouseau-mcp` with `--allow-canary-mint` for trusted orchestrator clients"
                ));
            }
            ToolDispatchResult::Executed(handle_canary_mint(arguments, engine))
        }
        other => ToolDispatchResult::UnknownTool(format!("unknown MCP tool `{other}`")),
    }
}

fn handle_status(arguments: Value, config: &McpServerConfig) -> McpCallToolResult {
    if let Err(e) = serde_json::from_value::<EmptyArgs>(arguments) {
        return McpCallToolResult::tool_error(format!(
            "invalid arguments for `{TOOL_STATUS}`: {e}"
        ));
    }
    let tools_enabled: Vec<String> = list_tools(config).into_iter().map(|t| t.name).collect();
    let payload = json!({
        "status": "OK",
        "server_name": "inspector-clouseau",
        "server_version": env!("CARGO_PKG_VERSION"),
        "transport": "stdio",
        "inbound_network_sockets": 0,
        "magnifying_glass": ClouseauMagnifyingGlass::issue_read_only(),
        "master_secret_configured": config.master_secret.is_some(),
        "allow_canary_mint": config.allow_canary_mint,
        "allow_unredacted": config.allow_unredacted,
        "features": {
            "hardened_unicode": cfg!(feature = "hardened-unicode"),
            "signed_receipts": cfg!(feature = "signed-receipts"),
            "sealed_reporting": cfg!(feature = "sealed-reporting"),
        },
        "tools_enabled": tools_enabled
    });
    McpCallToolResult::ok_json(&payload)
}

fn handle_scrub_triggers(arguments: Value, config: &McpServerConfig) -> McpCallToolResult {
    let args: ScrubTriggersArgs = match serde_json::from_value(arguments) {
        Ok(a) => a,
        Err(e) => {
            return McpCallToolResult::tool_error(format!(
                "invalid arguments for `{TOOL_SCRUB_TRIGGERS}`: {e}"
            ));
        }
    };
    if let Err(msg) = check_unredacted_allowed(args.redacted, config) {
        return McpCallToolResult::tool_error(msg);
    }
    let mut prompt_buf = args.prompt;
    let receipt = scrub_unicode_triggers_and_probe_date_shift_reversible(
        Uuid::new_v4(),
        &args.target,
        &mut prompt_buf,
        &args.baseline,
        &args.plus_365d,
        &args.minus_365d,
    );
    let output = if args.redacted {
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
    McpCallToolResult::ok_json(&output)
}

fn handle_canary_scan(arguments: Value, config: &McpServerConfig) -> McpCallToolResult {
    let args: CanaryScanArgs = match serde_json::from_value(arguments) {
        Ok(a) => a,
        Err(e) => {
            return McpCallToolResult::tool_error(format!(
                "invalid arguments for `{TOOL_CANARY_SCAN}`: {e}"
            ));
        }
    };
    if let Err(msg) = check_unredacted_allowed(args.redacted, config) {
        return McpCallToolResult::tool_error(msg);
    }
    let Some(secret) = config.master_secret.as_ref() else {
        return McpCallToolResult::tool_error(
            "master secret is not configured; set `CLOUSEAU_MASTER_SECRET` or pass `--secret-env` / `--secret-file` when starting `clouseau-mcp`",
        );
    };
    let mut ephemeral_engine = match InspectorClouseauEngine::from_master_secret(secret.as_slice())
    {
        Ok(e) => e,
        Err(e) => return McpCallToolResult::tool_error(e.to_string()),
    };
    if let Err(e) = ephemeral_engine.plant_canary(
        &args.tenant,
        &args.location,
        args.kind.into(),
        args.nonce,
        now_epoch_ms(),
    ) {
        return McpCallToolResult::tool_error(e.to_string());
    }
    let hits = ephemeral_engine
        .canary_vault()
        .scan_outbound_payload(&args.payload);
    let output = if args.redacted {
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
    McpCallToolResult::ok_json(&output)
}

fn handle_canary_mint(
    arguments: Value,
    engine: &mut Option<InspectorClouseauEngine>,
) -> McpCallToolResult {
    let args: CanaryMintArgs = match serde_json::from_value(arguments) {
        Ok(a) => a,
        Err(e) => {
            return McpCallToolResult::tool_error(format!(
                "invalid arguments for `{TOOL_CANARY_MINT}`: {e}"
            ));
        }
    };
    let Some(engine) = engine.as_mut() else {
        return McpCallToolResult::tool_error(
            "master secret is not configured; set `CLOUSEAU_MASTER_SECRET` or pass `--secret-env` / `--secret-file` when starting `clouseau-mcp`",
        );
    };
    match engine.plant_canary(
        &args.tenant,
        &args.location,
        args.kind.into(),
        args.nonce,
        now_epoch_ms(),
    ) {
        Ok(canary) => McpCallToolResult::ok_json(&json!({
            "status": "OK",
            "canary": canary
        })),
        Err(e) => McpCallToolResult::tool_error(e.to_string()),
    }
}

fn handle_stumble(
    arguments: Value,
    config: &McpServerConfig,
    engine: &mut Option<InspectorClouseauEngine>,
) -> McpCallToolResult {
    let args: StumbleArgs = match serde_json::from_value(arguments) {
        Ok(a) => a,
        Err(e) => {
            return McpCallToolResult::tool_error(format!(
                "invalid arguments for `{TOOL_STUMBLE}`: {e}"
            ));
        }
    };
    if let Err(msg) = check_unredacted_allowed(args.redacted, config) {
        return McpCallToolResult::tool_error(msg);
    }
    let Some(engine) = engine.as_mut() else {
        return McpCallToolResult::tool_error(
            "master secret is not configured; set `CLOUSEAU_MASTER_SECRET` or pass `--secret-env` / `--secret-file` when starting `clouseau-mcp`",
        );
    };
    let epoch_ms = now_epoch_ms();
    let receipt =
        match engine.stumble_and_inspect(&args.candidates, epoch_ms, Utc::now(), Uuid::new_v4()) {
            Ok(r) => r,
            Err(e) => return McpCallToolResult::tool_error(e.to_string()),
        };

    #[cfg(feature = "sealed-reporting")]
    if let Some(pubkey_hex) = args.seal_to_pubkey {
        let Some(secret) = config.master_secret.as_ref() else {
            return McpCallToolResult::tool_error(
                "master secret is required to derive witness auth key for sealed envelopes",
            );
        };
        let recipient_pk = match SecurityAdminPublicKey::from_hex(&pubkey_hex) {
            Ok(pk) => pk,
            Err(e) => return McpCallToolResult::tool_error(e.to_string()),
        };
        let witness_key = match WitnessAuthKey::from_master_secret(secret.as_slice()) {
            Ok(k) => k,
            Err(e) => return McpCallToolResult::tool_error(e.to_string()),
        };
        let mut sealer = EnvelopeSealer::new(
            recipient_pk,
            SealedFrameSize::Bytes4096,
            EnvelopeAuthScheme::WitnessHmacSha256(witness_key),
        );
        let plan = build_self_healing_plan(&receipt, Utc::now(), Uuid::new_v4());
        let witness = match authorize_human_auditor(
            AuditorRole::SecurityAdmin,
            "mcp_local_sealer",
            false,
            false,
        ) {
            Ok(w) => w,
            Err(e) => return McpCallToolResult::tool_error(e.to_string()),
        };
        let forensic = engine.forensic_payload_authorized(&witness, receipt, plan);
        let envelope = match sealer.seal(
            &SealedPayloadKind::ForensicCase(Box::new(forensic)),
            epoch_ms,
        ) {
            Ok(env) => env,
            Err(e) => return McpCallToolResult::tool_error(e.to_string()),
        };
        return McpCallToolResult::ok_json(&json!({
            "status": "OK",
            "envelope": envelope
        }));
    }

    if args.redacted {
        let operational_view = engine.operational_view(&receipt);
        let redacted_plan = build_redacted_self_healing_plan(&receipt, Utc::now(), Uuid::new_v4());
        return McpCallToolResult::ok_json(&json!({
            "status": "OK",
            "operational_view": operational_view,
            "self_healing_plan": redacted_plan
        }));
    }

    let self_healing_plan = build_self_healing_plan(&receipt, Utc::now(), Uuid::new_v4());
    McpCallToolResult::ok_json(&json!({
        "status": "OK",
        "receipt": receipt,
        "self_healing_plan": self_healing_plan
    }))
}

fn handle_verify_ledger(arguments: Value) -> McpCallToolResult {
    let args: VerifyLedgerArgs = match serde_json::from_value(arguments) {
        Ok(a) => a,
        Err(e) => {
            return McpCallToolResult::tool_error(format!(
                "invalid arguments for `{TOOL_VERIFY_LEDGER}`: {e}"
            ));
        }
    };
    let valid = verify_receipt_chain(&args.entries);
    McpCallToolResult::ok_json(&json!({
        "status": if valid { "PASS" } else { "TAMPERED" },
        "entries_verified": args.entries.len(),
        "chain_valid": valid
    }))
}

fn handle_drill(arguments: Value) -> McpCallToolResult {
    let args: DrillArgs = match serde_json::from_value(arguments) {
        Ok(a) => a,
        Err(e) => {
            return McpCallToolResult::tool_error(format!(
                "invalid arguments for `{TOOL_DRILL}`: {e}"
            ));
        }
    };
    let ephemeral_seed = format!("clouseau-mcp-cato-drill-{}", Uuid::new_v4());
    match run_cato_surprise_drill(args.scenario.into(), ephemeral_seed.as_bytes()) {
        Ok(report) => McpCallToolResult::ok_json(&json!({
            "status": if report.all_passed { "PASS" } else { "FAIL" },
            "report": report
        })),
        Err(e) => McpCallToolResult::tool_error(e.to_string()),
    }
}

#[cfg(feature = "sealed-reporting")]
fn handle_witness_verify(arguments: Value, config: &McpServerConfig) -> McpCallToolResult {
    let args: WitnessVerifyArgs = match serde_json::from_value(arguments) {
        Ok(a) => a,
        Err(e) => {
            return McpCallToolResult::tool_error(format!(
                "invalid arguments for `{TOOL_WITNESS_VERIFY}`: {e}"
            ));
        }
    };

    let frame_size = match args.frame_size {
        4096 => SealedFrameSize::Bytes4096,
        8192 => SealedFrameSize::Bytes8192,
        other => {
            return McpCallToolResult::tool_error(format!(
                "unsupported frame_size `{other}`; expected 4096 or 8192"
            ));
        }
    };

    #[cfg(feature = "signed-receipts")]
    let verify_key = match (args.use_server_witness_key, args.verifying_key_hex) {
        (true, Some(_)) => {
            return McpCallToolResult::tool_error(
                "conflicting witness keys; specify either `use_server_witness_key: true` or `verifying_key_hex`, not both",
            );
        }
        (false, Some(vk_hex)) => match ReceiptVerifyingKey::from_hex(&vk_hex) {
            Ok(vk) => WitnessVerifyKey::Ed25519(vk),
            Err(e) => return McpCallToolResult::tool_error(e.to_string()),
        },
        (true, None) => match resolve_server_witness_key(config) {
            Ok(k) => WitnessVerifyKey::WitnessHmacSha256(k),
            Err(msg) => return McpCallToolResult::tool_error(msg),
        },
        (false, None) => {
            return McpCallToolResult::tool_error(
                "missing witness verification key; provide `verifying_key_hex` or set `use_server_witness_key: true`",
            );
        }
    };

    #[cfg(not(feature = "signed-receipts"))]
    let verify_key = if args.use_server_witness_key {
        match resolve_server_witness_key(config) {
            Ok(k) => WitnessVerifyKey::WitnessHmacSha256(k),
            Err(msg) => return McpCallToolResult::tool_error(msg),
        }
    } else {
        return McpCallToolResult::tool_error(
            "missing witness verification key; set `use_server_witness_key: true`",
        );
    };

    let contract = WitnessLivenessContract {
        max_silence_ms: args.max_silence_ms,
        max_transit_delay_ms: args.max_transit_delay_ms,
    };
    let mut verifier = EnvelopeChainVerifier::new(frame_size, contract, verify_key);
    let mut verdicts: Vec<WitnessVerdict> = Vec::with_capacity(args.envelopes.len());
    for envelope in &args.envelopes {
        let arrived_ms = envelope.header.emitted_at_epoch_ms;
        verdicts.push(verifier.verify_envelope(envelope, arrived_ms));
    }
    let effective_now_ms = args.now_epoch_ms.unwrap_or_else(now_epoch_ms);
    let liveness_verdict = verifier.check_liveness(effective_now_ms);
    let all_healthy = verdicts.iter().all(|v| *v == WitnessVerdict::Healthy)
        && liveness_verdict == WitnessVerdict::Healthy;

    McpCallToolResult::ok_json(&json!({
        "status": if all_healthy { "HEALTHY" } else { "VIOLATION" },
        "envelopes_verified": args.envelopes.len(),
        "verdicts": verdicts,
        "liveness_verdict": liveness_verdict
    }))
}

#[cfg(feature = "sealed-reporting")]
fn resolve_server_witness_key(config: &McpServerConfig) -> Result<WitnessAuthKey, String> {
    if let Some(ref k) = config.witness_auth_key {
        return Ok(k.clone());
    }
    if let Some(ref secret) = config.master_secret {
        return WitnessAuthKey::from_master_secret(secret.as_slice()).map_err(|e| e.to_string());
    }
    Err(
        "no server witness auth key configured; pass `--witness-auth-key-file` or configure a master secret"
            .to_string(),
    )
}
