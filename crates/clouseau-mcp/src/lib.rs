#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! # `clouseau-mcp`
//!
//! Strictly read-only, stdio-only Model Context Protocol (MCP) server for [`inspector_clouseau`].
//!
//! ## Security & Trust-Boundary Invariants
//! 1. **Zero Inbound Network Sockets**: Communicates exclusively over newline-delimited JSON-RPC
//!    2.0 on `stdin`/`stdout`, preserving `SECURITY.md`'s zero-inbound-network invariant.
//! 2. **Strict I-JSON Framing & Memory Cap**: Every inbound JSON-RPC frame is capped at
//!    `MAX_JSON_INPUT_BYTES` (4 MiB) and parsed with [`inspector_clouseau::deserialize_strict_ijson`]
//!    to reject duplicate-key smuggling and excessive nesting depth.
//! 3. **Interception-Safe Redacted Defaults**: `clouseau_stumble`, `clouseau_canary_scan`, and
//!    `clouseau_scrub_triggers` default to redacted output (`redacted: true`). Requesting
//!    `redacted: false` is rejected unless the server is started with `--allow-unredacted`.
//! 4. **Zero Secret Egress & Gated Canary Minting**: Master secrets and witness HMAC keys are
//!    provisioned exclusively out-of-band via environment variables or `0400`/`0600` files—never
//!    via MCP tool arguments. `clouseau_canary_mint` is hidden and disabled unless explicitly
//!    enabled with `--allow-canary-mint` for trusted orchestrator clients. Offline `unseal` is
//!    permanently excluded from MCP.

pub mod config;
pub mod protocol;
pub mod server;
pub mod tools;

#[cfg(feature = "sealed-reporting")]
pub use config::read_witness_auth_key_file;
pub use config::{
    DEFAULT_SECRET_ENV_VAR, MAX_SECRET_BYTES, McpConfigError, McpServerConfig, SecretSources,
    check_secret_file_permissions, read_bounded_secret, resolve_optional_master_secret,
};
pub use protocol::{
    DEFAULT_PROTOCOL_VERSION, ERR_INTERNAL_ERROR, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST,
    ERR_METHOD_NOT_FOUND, ERR_PARSE_ERROR, JSONRPC_VERSION, JsonRpcError, JsonRpcRequest,
    JsonRpcResponse, McpCallToolResult, McpContentBlock, McpToolAnnotations, McpToolDefinition,
    SUPPORTED_PROTOCOL_VERSIONS, negotiate_protocol_version,
};
pub use server::{ClouseauMcpServer, SERVER_INSTRUCTIONS};
#[cfg(feature = "sealed-reporting")]
pub use tools::TOOL_WITNESS_VERIFY;
pub use tools::{
    TOOL_CANARY_MINT, TOOL_CANARY_SCAN, TOOL_DRILL, TOOL_SCRUB_TRIGGERS, TOOL_STATUS, TOOL_STUMBLE,
    TOOL_VERIFY_LEDGER, ToolDispatchResult, dispatch_tool, list_tools,
};
