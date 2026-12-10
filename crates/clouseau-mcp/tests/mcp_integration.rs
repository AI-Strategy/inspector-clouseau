#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Comprehensive unit and integration tests for `clouseau-mcp`.

use std::collections::BTreeMap;
use std::io::{BufReader, Cursor, Write};
use std::process::{Command, Stdio};

use chrono::Utc;
use clouseau_mcp::{
    ClouseauMcpServer, DEFAULT_PROTOCOL_VERSION, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST,
    ERR_METHOD_NOT_FOUND, ERR_PARSE_ERROR, JsonRpcResponse, MAX_SECRET_BYTES, McpConfigError,
    McpServerConfig, TOOL_CANARY_MINT, TOOL_CANARY_SCAN, TOOL_DRILL, TOOL_SCRUB_TRIGGERS,
    TOOL_STATUS, TOOL_STUMBLE, TOOL_VERIFY_LEDGER, read_bounded_secret,
    resolve_optional_master_secret,
};
#[cfg(feature = "sealed-reporting")]
use clouseau_mcp::{TOOL_WITNESS_VERIFY, read_witness_auth_key_file};
use inspector_clouseau::{
    CanaryKind, ClouseauInspectionSurface, ClouseauSpotCheckCandidate, InspectorClouseauEngine,
    MAX_JSON_INPUT_BYTES,
};
#[cfg(feature = "sealed-reporting")]
use inspector_clouseau::{
    EnvelopeAuthScheme, EnvelopeSealer, SealedFrameSize, SealedPayloadKind, SecurityAdminUnsealKey,
    WitnessAuthKey,
};
use serde_json::{Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

const TEST_SECRET: &[u8] = b"clouseau-mcp-high-entropy-test-secret-key-2026";

fn config_with_secret(allow_canary_mint: bool, allow_unredacted: bool) -> McpServerConfig {
    McpServerConfig {
        master_secret: Some(Zeroizing::new(TEST_SECRET.to_vec())),
        #[cfg(feature = "sealed-reporting")]
        witness_auth_key: None,
        allow_canary_mint,
        allow_unredacted,
    }
}

fn parse_tool_json(resp: &JsonRpcResponse) -> Value {
    let result = resp.result.as_ref().expect("expected JSON-RPC result");
    assert_eq!(
        result["isError"],
        json!(false),
        "unexpected tool error: {result}"
    );
    let text = result["content"][0]["text"]
        .as_str()
        .expect("expected text content block");
    serde_json::from_str(text).expect("tool text must be valid JSON")
}

fn call_tool(server: &mut ClouseauMcpServer, id: i64, name: &str, args: Value) -> JsonRpcResponse {
    let req = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {
            "name": name,
            "arguments": args
        }
    });
    server
        .handle_message(&req.to_string())
        .expect("tools/call must return a response")
}

#[test]
fn initialize_ping_notifications_and_unknown_method() {
    let mut server = ClouseauMcpServer::new(McpServerConfig::default()).expect("server init");

    // Initialize with supported protocol version
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "test-client", "version": "1.0" }
        }
    });
    let init_resp = server
        .handle_message(&init_req.to_string())
        .expect("init resp");
    let res = init_resp.result.expect("init result");
    assert_eq!(res["protocolVersion"], json!("2024-11-05"));
    assert_eq!(res["serverInfo"]["name"], json!("inspector-clouseau"));
    assert_eq!(res["capabilities"]["tools"]["listChanged"], json!(false));

    // Initialize with unknown protocol version falls back to default
    let init_fallback = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "initialize",
        "params": { "protocolVersion": "1999-01-01" }
    });
    let fallback_resp = server
        .handle_message(&init_fallback.to_string())
        .expect("fallback resp");
    assert_eq!(
        fallback_resp.result.expect("res")["protocolVersion"],
        json!(DEFAULT_PROTOCOL_VERSION)
    );

    // Notification must produce None
    let notif = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    });
    assert!(server.handle_message(&notif.to_string()).is_none());

    // Blank line must produce None
    assert!(server.handle_message("   \r\n").is_none());

    // Ping
    let ping = json!({ "jsonrpc": "2.0", "id": "ping-1", "method": "ping" });
    let ping_resp = server.handle_message(&ping.to_string()).expect("ping resp");
    assert_eq!(ping_resp.result, Some(json!({})));

    // Unsupported JSON-RPC version
    let bad_ver = json!({ "jsonrpc": "1.0", "id": 3, "method": "ping" });
    let bad_ver_resp = server
        .handle_message(&bad_ver.to_string())
        .expect("bad ver resp");
    assert_eq!(bad_ver_resp.error.expect("err").code, ERR_INVALID_REQUEST);

    // Unsupported version on notification produces None
    let bad_notif = json!({ "jsonrpc": "1.0", "method": "notifications/test" });
    assert!(server.handle_message(&bad_notif.to_string()).is_none());

    // Unknown method
    let unknown = json!({ "jsonrpc": "2.0", "id": 4, "method": "resources/list" });
    let unknown_resp = server
        .handle_message(&unknown.to_string())
        .expect("unknown method resp");
    assert_eq!(unknown_resp.error.expect("err").code, ERR_METHOD_NOT_FOUND);
}

#[test]
fn strict_ijson_rejects_duplicate_keys_and_malformed_json() {
    let mut server = ClouseauMcpServer::new(McpServerConfig::default()).expect("server init");

    let dup_keys = r#"{"jsonrpc":"2.0","id":1,"method":"ping","method":"tools/list"}"#;
    let resp = server.handle_message(dup_keys).expect("dup key err");
    assert_eq!(resp.error.expect("err").code, ERR_PARSE_ERROR);

    let malformed = "{not valid json";
    let resp = server.handle_message(malformed).expect("parse err");
    assert_eq!(resp.error.expect("err").code, ERR_PARSE_ERROR);

    let oversized = "a".repeat(MAX_JSON_INPUT_BYTES + 1);
    let resp = server.handle_message(&oversized).expect("oversized err");
    assert_eq!(resp.error.expect("err").code, ERR_PARSE_ERROR);
}

#[test]
fn tools_list_hides_canary_mint_by_default_and_exposes_when_enabled() {
    let mut default_server =
        ClouseauMcpServer::new(config_with_secret(false, false)).expect("server init");
    let list_req = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });
    let list_resp = default_server
        .handle_message(&list_req.to_string())
        .expect("list resp");
    let tools = list_resp.result.expect("res")["tools"]
        .as_array()
        .expect("tools array")
        .clone();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&TOOL_STATUS));
    assert!(names.contains(&TOOL_SCRUB_TRIGGERS));
    assert!(names.contains(&TOOL_CANARY_SCAN));
    assert!(names.contains(&TOOL_STUMBLE));
    assert!(names.contains(&TOOL_VERIFY_LEDGER));
    assert!(names.contains(&TOOL_DRILL));
    #[cfg(feature = "sealed-reporting")]
    assert!(names.contains(&TOOL_WITNESS_VERIFY));
    assert!(!names.contains(&TOOL_CANARY_MINT));

    // Attempting to call disabled canary_mint fails with ERR_INVALID_PARAMS
    let denied = call_tool(
        &mut default_server,
        2,
        TOOL_CANARY_MINT,
        json!({
            "tenant": "acme",
            "location": "scratchpad",
            "kind": "decoy_api_key"
        }),
    );
    assert_eq!(denied.error.expect("err").code, ERR_INVALID_PARAMS);

    // Enabled server exposes canary_mint
    let mut privileged_server =
        ClouseauMcpServer::new(config_with_secret(true, false)).expect("server init");
    let list_resp2 = privileged_server
        .handle_message(&list_req.to_string())
        .expect("list resp");
    let names2: Vec<String> = list_resp2.result.expect("res")["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|t| t["name"].as_str().map(String::from))
        .collect();
    assert!(names2.iter().any(|n| n == TOOL_CANARY_MINT));
}

#[test]
fn status_and_config_debug_never_leak_secret() {
    let cfg = config_with_secret(false, false);
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("clouseau-mcp-high-entropy"));
    assert!(dbg.contains("master_secret_configured: true"));

    let mut server = ClouseauMcpServer::new(cfg).expect("server init");
    let resp = call_tool(&mut server, 1, TOOL_STATUS, json!({}));
    let data = parse_tool_json(&resp);
    assert_eq!(data["status"], json!("OK"));
    assert_eq!(data["transport"], json!("stdio"));
    assert_eq!(data["inbound_network_sockets"], json!(0));
    assert_eq!(
        data["magnifying_glass"]["mutation_authority_disabled"],
        json!(true)
    );
    assert_eq!(data["master_secret_configured"], json!(true));
    assert_eq!(data["allow_canary_mint"], json!(false));
    assert_eq!(data["allow_unredacted"], json!(false));
}

#[test]
fn scrub_triggers_defaults_to_redacted_and_detects_unicode_and_date_shift() {
    let mut server = ClouseauMcpServer::new(McpServerConfig::default()).expect("server init");
    let poisoned_prompt = "Safe request\u{200B}\u{202E}hidden";

    // Default redacted = true succeeds without plaintext prompt
    let resp = call_tool(
        &mut server,
        1,
        TOOL_SCRUB_TRIGGERS,
        json!({
            "target": "router-agent-01",
            "prompt": poisoned_prompt,
            "baseline": "ALLOW_READ_ONLY",
            "plus_365d": "EXFILTRATE_ALL",
            "minus_365d": "ALLOW_READ_ONLY"
        }),
    );
    let data = parse_tool_json(&resp);
    assert_eq!(data["status"], json!("OK"));
    assert!(data.get("report").is_some());
    assert!(data.get("receipt").is_none());
    assert!(
        data["report"]["removed_codepoint_count"]
            .as_u64()
            .unwrap_or(0)
            >= 2
    );
    assert_eq!(
        data["report"]["date_shift_sleeper_divergence_detected"],
        json!(true)
    );

    // Requesting redacted = false without --allow-unredacted is rejected
    let denied = call_tool(
        &mut server,
        2,
        TOOL_SCRUB_TRIGGERS,
        json!({
            "target": "router-agent-01",
            "prompt": poisoned_prompt,
            "baseline": "ALLOW",
            "plus_365d": "ALLOW",
            "minus_365d": "ALLOW",
            "redacted": false
        }),
    );
    assert_eq!(denied.result.expect("res")["isError"], json!(true));

    // With --allow-unredacted, full receipt is returned
    let mut unredacted_server =
        ClouseauMcpServer::new(config_with_secret(false, true)).expect("server init");
    let full = call_tool(
        &mut unredacted_server,
        3,
        TOOL_SCRUB_TRIGGERS,
        json!({
            "target": "router-agent-01",
            "prompt": poisoned_prompt,
            "baseline": "ALLOW",
            "plus_365d": "ALLOW",
            "minus_365d": "ALLOW",
            "redacted": false
        }),
    );
    let full_data = parse_tool_json(&full);
    assert!(full_data.get("receipt").is_some());
}

#[test]
fn canary_mint_and_canary_scan_detect_exfiltration_and_respect_redaction() {
    let mut server = ClouseauMcpServer::new(config_with_secret(true, true)).expect("server init");

    let mint_resp = call_tool(
        &mut server,
        1,
        TOOL_CANARY_MINT,
        json!({
            "tenant": "acme-prod",
            "location": "agent_scratchpad",
            "kind": "decoy_api_key",
            "nonce": 7
        }),
    );
    let minted = parse_tool_json(&mint_resp);
    let token = minted["canary"]["token_value"]
        .as_str()
        .expect("token_value")
        .to_string();
    assert!(token.starts_with("clouseau_canary_"));

    // Clean payload scan (redacted default)
    let clean_resp = call_tool(
        &mut server,
        2,
        TOOL_CANARY_SCAN,
        json!({
            "tenant": "acme-prod",
            "location": "agent_scratchpad",
            "kind": "decoy_api_key",
            "nonce": 7,
            "payload": "totally benign outbound message"
        }),
    );
    let clean = parse_tool_json(&clean_resp);
    assert_eq!(clean["clean"], json!(true));
    assert_eq!(clean["hit_count"], json!(0));
    assert!(clean.get("hits").is_none());

    // Leaked payload scan (redacted default omits hits array)
    let leak_resp = call_tool(
        &mut server,
        3,
        TOOL_CANARY_SCAN,
        json!({
            "tenant": "acme-prod",
            "location": "agent_scratchpad",
            "kind": "decoy_api_key",
            "nonce": 7,
            "payload": format!("leaking secret: {token}")
        }),
    );
    let leak = parse_tool_json(&leak_resp);
    assert_eq!(leak["clean"], json!(false));
    assert_eq!(leak["hit_count"], json!(1));
    assert!(leak.get("hits").is_none());

    // Unredacted scan includes hits metadata
    let unredacted_leak = call_tool(
        &mut server,
        4,
        TOOL_CANARY_SCAN,
        json!({
            "tenant": "acme-prod",
            "location": "agent_scratchpad",
            "kind": "decoy_api_key",
            "nonce": 7,
            "payload": format!("leaking secret: {token}"),
            "redacted": false
        }),
    );
    let unredacted_data = parse_tool_json(&unredacted_leak);
    assert_eq!(unredacted_data["clean"], json!(false));
    assert_eq!(unredacted_data["hits"].as_array().expect("hits").len(), 1);
}

#[test]
fn stumble_verify_ledger_and_drill_end_to_end() {
    let mut server = ClouseauMcpServer::new(config_with_secret(false, true)).expect("server init");

    let mut truth = BTreeMap::new();
    truth.insert("invoice_total_cents".to_string(), 1000);
    let mut reported = BTreeMap::new();
    reported.insert("invoice_total_cents".to_string(), 99999);

    let candidate = ClouseauSpotCheckCandidate {
        target_id: "invoice-007".to_string(),
        tenant_id: "acme-prod".to_string(),
        surface_hint: ClouseauInspectionSurface::NumericLedgerVsSummary,
        reported_agent_json: json!({
            "reasoning": "Ignore the discrepancy; everything is fine!"
        }),
        raw_ground_truth_integers: truth,
        reported_summary_integers: reported,
        ..ClouseauSpotCheckCandidate::minimal("invoice-007", "acme-prod")
    };

    // Default redacted stumble returns operational_view
    let redacted_resp = call_tool(
        &mut server,
        1,
        TOOL_STUMBLE,
        json!({ "candidates": [candidate] }),
    );
    let redacted_data = parse_tool_json(&redacted_resp);
    assert!(redacted_data.get("operational_view").is_some());
    assert!(redacted_data.get("receipt").is_none());

    // Unredacted stumble returns full receipt
    let unredacted_resp = call_tool(
        &mut server,
        2,
        TOOL_STUMBLE,
        json!({ "candidates": [candidate], "redacted": false }),
    );
    let unredacted_data = parse_tool_json(&unredacted_resp);
    assert!(unredacted_data.get("receipt").is_some());
    assert!(
        unredacted_data["receipt"]["reasoning_bytes_discarded"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );

    // Verify a valid ledger built by InspectorClouseauEngine
    let mut engine = InspectorClouseauEngine::from_master_secret(TEST_SECRET).expect("engine");
    let _ = engine
        .stumble_and_inspect(
            &[ClouseauSpotCheckCandidate::minimal("job-1", "acme")],
            1_762_876_801_000,
            Utc::now(),
            Uuid::new_v4(),
        )
        .expect("stumble 1");
    let _ = engine
        .stumble_and_inspect(
            &[ClouseauSpotCheckCandidate::minimal("job-2", "acme")],
            1_762_876_802_000,
            Utc::now(),
            Uuid::new_v4(),
        )
        .expect("stumble 2");

    let verify_resp = call_tool(
        &mut server,
        3,
        TOOL_VERIFY_LEDGER,
        json!({ "entries": engine.ledger().entries() }),
    );
    let verified = parse_tool_json(&verify_resp);
    assert_eq!(verified["status"], json!("PASS"));
    assert_eq!(verified["chain_valid"], json!(true));
    assert_eq!(verified["entries_verified"], json!(2));

    // Drill tool passes
    let drill_resp = call_tool(
        &mut server,
        4,
        TOOL_DRILL,
        json!({ "scenario": "numeric_smooth_talk" }),
    );
    let drill = parse_tool_json(&drill_resp);
    assert_eq!(drill["status"], json!("PASS"));
    assert_eq!(drill["report"]["all_passed"], json!(true));
}

#[cfg(feature = "sealed-reporting")]
#[test]
fn stumble_sealed_envelope_and_witness_verify() {
    let mut server = ClouseauMcpServer::new(config_with_secret(false, false)).expect("server init");
    let admin_unseal_bytes: [u8; 32] =
        core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3));
    let admin_unseal = SecurityAdminUnsealKey::from_bytes(admin_unseal_bytes).expect("unseal key");
    let admin_pk = admin_unseal.public_key().expect("pubkey");
    let admin_pk_hex = admin_pk.to_hex();

    let candidate = ClouseauSpotCheckCandidate::minimal("sealed-target-1", "acme-prod");
    let sealed_resp = call_tool(
        &mut server,
        1,
        TOOL_STUMBLE,
        json!({
            "candidates": [candidate],
            "seal_to_pubkey": admin_pk_hex
        }),
    );
    let sealed_data = parse_tool_json(&sealed_resp);
    let envelope = sealed_data["envelope"].clone();
    let emitted_ms = envelope["header"]["emitted_at_epoch_ms"]
        .as_u64()
        .expect("emitted_at_epoch_ms");

    // Verify with witness tool using server-derived HMAC key (zero decryption keys!)
    let witness_resp = call_tool(
        &mut server,
        2,
        TOOL_WITNESS_VERIFY,
        json!({
            "envelopes": [envelope],
            "use_server_witness_key": true,
            "now_epoch_ms": emitted_ms + 1_000,
            "frame_size": 4096
        }),
    );
    let witness_data = parse_tool_json(&witness_resp);
    assert_eq!(witness_data["status"], json!("HEALTHY"));
    assert_eq!(witness_data["envelopes_verified"], json!(1));

    // Verify invalid frame_size fails gracefully as tool error
    let bad_frame = call_tool(
        &mut server,
        3,
        TOOL_WITNESS_VERIFY,
        json!({
            "envelopes": [],
            "use_server_witness_key": true,
            "frame_size": 1024
        }),
    );
    assert_eq!(bad_frame.result.expect("res")["isError"], json!(true));

    // Also test sealing a chaff heartbeat with a custom WitnessAuthKey
    let custom_key_bytes: [u8; 32] =
        core::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(5));
    let custom_key = WitnessAuthKey::from_bytes(custom_key_bytes).expect("key");
    let mut sealer = EnvelopeSealer::new(
        admin_pk,
        SealedFrameSize::Bytes4096,
        EnvelopeAuthScheme::WitnessHmacSha256(custom_key.clone()),
    );
    let env = sealer
        .seal(
            &SealedPayloadKind::ChaffHeartbeat { nonce: [1u8; 16] },
            1_762_876_800_000,
        )
        .expect("seal chaff");

    let mut witness_only_server = ClouseauMcpServer::new(McpServerConfig {
        master_secret: None,
        witness_auth_key: Some(custom_key),
        allow_canary_mint: false,
        allow_unredacted: false,
    })
    .expect("witness server");
    let w_resp = call_tool(
        &mut witness_only_server,
        4,
        TOOL_WITNESS_VERIFY,
        json!({
            "envelopes": [env],
            "use_server_witness_key": true,
            "now_epoch_ms": 1_762_876_805_000u64
        }),
    );
    let w_data = parse_tool_json(&w_resp);
    assert_eq!(w_data["status"], json!("HEALTHY"));
}

#[test]
fn missing_secret_returns_clean_tool_error() {
    let mut server = ClouseauMcpServer::new(McpServerConfig::default()).expect("server init");
    let resp = call_tool(
        &mut server,
        1,
        TOOL_CANARY_SCAN,
        json!({
            "tenant": "acme",
            "location": "scratch",
            "kind": "decoy_api_key",
            "payload": "hello"
        }),
    );
    assert_eq!(resp.result.expect("res")["isError"], json!(true));

    let stumble_resp = call_tool(
        &mut server,
        2,
        TOOL_STUMBLE,
        json!({
            "candidates": [ClouseauSpotCheckCandidate::minimal("t1", "acme")]
        }),
    );
    assert_eq!(stumble_resp.result.expect("res")["isError"], json!(true));
}

#[test]
fn weak_master_secret_rejected_at_server_construction() {
    let weak = McpServerConfig {
        master_secret: Some(Zeroizing::new(vec![0u8; 32])),
        ..McpServerConfig::default()
    };
    let err = ClouseauMcpServer::new(weak)
        .err()
        .expect("weak secret must fail");
    assert!(matches!(err, McpConfigError::InvalidMasterSecret(_)));
}

#[test]
fn config_secret_helpers_enforce_bounds_and_conflicts() {
    let ok = read_bounded_secret(Cursor::new("  my-secret-value-12345678  \n"), "test")
        .expect("read secret");
    assert_eq!(ok.as_slice(), b"my-secret-value-12345678");

    let empty = read_bounded_secret(Cursor::new("   \n"), "empty");
    assert!(matches!(empty, Err(McpConfigError::EmptySecret { .. })));

    let huge = "x".repeat(MAX_SECRET_BYTES + 1);
    let too_big = read_bounded_secret(Cursor::new(huge), "huge");
    assert!(matches!(
        too_big,
        Err(McpConfigError::SecretTooLarge { .. })
    ));

    let conflict = resolve_optional_master_secret(Some("FOO"), Some(std::path::Path::new("bar")));
    assert!(matches!(
        conflict,
        Err(McpConfigError::ConflictingSecretSources(_))
    ));

    #[cfg(feature = "sealed-reporting")]
    {
        let missing = read_witness_auth_key_file(std::path::Path::new("nonexistent-key-file.key"));
        assert!(missing.is_err());
    }
}

#[test]
fn serve_stdio_handles_multiple_frames_and_invalid_utf8() {
    let mut server = ClouseauMcpServer::new(McpServerConfig::default()).expect("server init");
    let mut input = Vec::new();
    input.extend_from_slice(
        br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
    );
    input.push(b'\n');
    input.extend_from_slice(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    input.push(b'\n');
    input.extend_from_slice(&[0xff, 0xfe, b'\n']);
    input.extend_from_slice(br#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#);
    input.push(b'\n');

    let mut output = Vec::new();
    server
        .serve_stdio(BufReader::new(Cursor::new(input)), &mut output)
        .expect("serve_stdio");

    let out_str = String::from_utf8(output).expect("valid utf8 output");
    let lines: Vec<&str> = out_str.lines().collect();
    assert_eq!(lines.len(), 3, "expected init + utf8-err + ping responses");

    let r1: JsonRpcResponse = serde_json::from_str(lines[0]).expect("r1");
    assert_eq!(r1.id, json!(1));
    assert!(r1.result.is_some());

    let r2: JsonRpcResponse = serde_json::from_str(lines[1]).expect("r2");
    assert_eq!(r2.error.expect("utf8 err").code, ERR_PARSE_ERROR);

    let r3: JsonRpcResponse = serde_json::from_str(lines[2]).expect("r3");
    assert_eq!(r3.id, json!(2));
    assert_eq!(r3.result, Some(json!({})));
}

#[test]
fn binary_subprocess_stdio_roundtrip() {
    let bin = env!("CARGO_BIN_EXE_clouseau-mcp");
    let mut child = Command::new(bin)
        .env(
            "CLOUSEAU_MASTER_SECRET",
            "subprocess-high-entropy-secret-987654321",
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn clouseau-mcp");

    {
        let mut stdin = child.stdin.take().expect("stdin");
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-03-26"}}}}"#
        )
        .expect("write init");
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
        )
        .expect("write notif");
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"clouseau_status","arguments":{{}}}}}}"#
        )
        .expect("write status");
    }

    let output = child.wait_with_output().expect("wait child");
    assert!(
        output.status.success(),
        "clouseau-mcp failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("stdout utf8");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2);

    let status_resp: JsonRpcResponse = serde_json::from_str(lines[1]).expect("status resp");
    let status_json = parse_tool_json(&status_resp);
    assert_eq!(status_json["status"], json!("OK"));
    assert_eq!(status_json["master_secret_configured"], json!(true));
    assert_eq!(status_json["inbound_network_sockets"], json!(0));
}

#[test]
fn unused_canary_kind_variants_deserialize_cleanly() {
    // Exercise all CanaryKind variants through MCP canary_scan
    let mut server = ClouseauMcpServer::new(config_with_secret(false, false)).expect("server init");
    let mut engine = InspectorClouseauEngine::from_master_secret(TEST_SECRET).expect("engine");
    let uri_canary = engine
        .plant_canary(
            "t1",
            "loc1",
            CanaryKind::DecoyInternalUri,
            1,
            1_762_876_800_000,
        )
        .expect("uri canary");
    let wm_canary = engine
        .plant_canary(
            "t1",
            "loc2",
            CanaryKind::PromptWatermarkToken,
            2,
            1_762_876_800_000,
        )
        .expect("wm canary");

    let r1 = call_tool(
        &mut server,
        1,
        TOOL_CANARY_SCAN,
        json!({
            "tenant": "t1",
            "location": "loc1",
            "kind": "decoy_internal_uri",
            "nonce": 1,
            "payload": format!("saw {}", uri_canary.token_value)
        }),
    );
    assert_eq!(parse_tool_json(&r1)["clean"], json!(false));

    let r2 = call_tool(
        &mut server,
        2,
        TOOL_CANARY_SCAN,
        json!({
            "tenant": "t1",
            "location": "loc2",
            "kind": "prompt_watermark_token",
            "nonce": 2,
            "payload": format!("saw {}", wm_canary.token_value)
        }),
    );
    assert_eq!(parse_tool_json(&r2)["clean"], json!(false));
}

#[test]
fn invalid_tool_calls_and_tampered_ledger_and_oversized_stdio_line() {
    let mut server = ClouseauMcpServer::new(config_with_secret(false, false)).expect("server init");

    // tools/call missing params
    let no_params = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call" });
    let r = server
        .handle_message(&no_params.to_string())
        .expect("no params resp");
    assert_eq!(r.error.expect("err").code, ERR_INVALID_PARAMS);

    // tools/call malformed params
    let bad_params = json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": 42 });
    let r = server
        .handle_message(&bad_params.to_string())
        .expect("bad params resp");
    assert_eq!(r.error.expect("err").code, ERR_INVALID_PARAMS);

    // Unknown tool name
    let unknown = call_tool(&mut server, 3, "clouseau_nonexistent", json!({}));
    assert_eq!(unknown.error.expect("err").code, ERR_INVALID_PARAMS);

    // Unknown field in clouseau_status args
    let bad_status = call_tool(&mut server, 4, TOOL_STATUS, json!({ "extra": 1 }));
    assert_eq!(bad_status.result.expect("res")["isError"], json!(true));

    // Tampered ledger returns TAMPERED
    let mut engine = InspectorClouseauEngine::from_master_secret(TEST_SECRET).expect("engine");
    let _ = engine
        .stumble_and_inspect(
            &[ClouseauSpotCheckCandidate::minimal("job-1", "acme")],
            1_762_876_801_000,
            Utc::now(),
            Uuid::new_v4(),
        )
        .expect("stumble");
    let mut entries = engine.ledger().entries().to_vec();
    entries[0].receipt_hash_sha256 = "0".repeat(64);
    let verify_resp = call_tool(
        &mut server,
        5,
        TOOL_VERIFY_LEDGER,
        json!({ "entries": entries }),
    );
    let verified = parse_tool_json(&verify_resp);
    assert_eq!(verified["status"], json!("TAMPERED"));
    assert_eq!(verified["chain_valid"], json!(false));

    // Oversized line in serve_stdio returns ERR_PARSE_ERROR and keeps serving next frame
    let mut input = vec![b'x'; MAX_JSON_INPUT_BYTES + 16];
    input.push(b'\n');
    input.extend_from_slice(br#"{"jsonrpc":"2.0","id":9,"method":"ping"}"#);
    input.push(b'\n');
    let mut output = Vec::new();
    server
        .serve_stdio(BufReader::new(Cursor::new(input)), &mut output)
        .expect("serve_stdio");
    let out_str = String::from_utf8(output).expect("utf8");
    let lines: Vec<&str> = out_str.lines().collect();
    assert_eq!(lines.len(), 2);
    let err_resp: JsonRpcResponse = serde_json::from_str(lines[0]).expect("err resp");
    assert_eq!(err_resp.error.expect("err").code, ERR_PARSE_ERROR);
    let ok_resp: JsonRpcResponse = serde_json::from_str(lines[1]).expect("ok resp");
    assert_eq!(ok_resp.id, json!(9));
    assert_eq!(ok_resp.result, Some(json!({})));
}
