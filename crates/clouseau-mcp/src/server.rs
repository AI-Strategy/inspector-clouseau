#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Stdio JSON-RPC 2.0 MCP server loop for `clouseau-mcp`.

use std::io::{self, BufRead, Write};

use inspector_clouseau::{
    InspectorClouseauEngine, MAX_JSON_INPUT_BYTES, StrictJsonLimits, deserialize_strict_ijson,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::config::{McpConfigError, McpServerConfig};
use crate::protocol::{
    ERR_INVALID_PARAMS, ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND, ERR_PARSE_ERROR,
    JSONRPC_VERSION, JsonRpcRequest, JsonRpcResponse, negotiate_protocol_version,
};
use crate::tools::{ToolDispatchResult, dispatch_tool, list_tools};

/// Server instructions returned during MCP `initialize`.
pub const SERVER_INSTRUCTIONS: &str = "Inspector Clouseau MCP server: strictly read-only, reasoning-blinded AI spot-auditor. All audit tools default to interception-safe redacted output and never mutate external state.";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InitializeParams {
    #[serde(default)]
    protocol_version: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CallToolParams {
    name: String,
    #[serde(default)]
    arguments: Option<Value>,
}

/// Stateful, stdio-only MCP server wrapping [`InspectorClouseauEngine`].
pub struct ClouseauMcpServer {
    config: McpServerConfig,
    engine: Option<InspectorClouseauEngine>,
    strict_limits: StrictJsonLimits,
}

impl ClouseauMcpServer {
    /// Construct a new MCP server from [`McpServerConfig`], validating the master secret if present.
    pub fn new(config: McpServerConfig) -> Result<Self, McpConfigError> {
        let engine = match config.master_secret.as_ref() {
            Some(secret) => Some(
                InspectorClouseauEngine::from_master_secret(secret.as_slice())
                    .map_err(|e| McpConfigError::InvalidMasterSecret(e.to_string()))?,
            ),
            None => None,
        };
        Ok(Self {
            config,
            engine,
            strict_limits: StrictJsonLimits::default(),
        })
    }

    /// Inspect the active server configuration (redacted in `Debug`).
    #[must_use]
    pub fn config(&self) -> &McpServerConfig {
        &self.config
    }

    /// Process a single newline-delimited JSON-RPC 2.0 message.
    ///
    /// Returns `Ok(Some(response))` for requests that expect a reply, or `Ok(None)` for
    /// notifications and blank lines.
    pub fn handle_message(&mut self, raw_line: &str) -> Option<JsonRpcResponse> {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            return None;
        }
        if trimmed.len() > MAX_JSON_INPUT_BYTES {
            return Some(JsonRpcResponse::err(
                Value::Null,
                ERR_PARSE_ERROR,
                format!(
                    "JSON-RPC frame exceeds maximum allowed size of {MAX_JSON_INPUT_BYTES} bytes"
                ),
            ));
        }

        let req: JsonRpcRequest = match deserialize_strict_ijson(trimmed, &self.strict_limits) {
            Ok(r) => r,
            Err(e) => {
                return Some(JsonRpcResponse::err(
                    Value::Null,
                    ERR_PARSE_ERROR,
                    format!("invalid strict I-JSON request: {e}"),
                ));
            }
        };

        let is_notification = req.id.is_none();
        let id = req.id.unwrap_or(Value::Null);

        if req.jsonrpc != JSONRPC_VERSION {
            if is_notification {
                return None;
            }
            return Some(JsonRpcResponse::err(
                id,
                ERR_INVALID_REQUEST,
                format!(
                    "unsupported jsonrpc version `{}`; expected `{JSONRPC_VERSION}`",
                    req.jsonrpc
                ),
            ));
        }

        // Notifications never elicit a response per JSON-RPC 2.0 / MCP specification.
        if is_notification {
            return None;
        }

        let response = match req.method.as_str() {
            "initialize" => self.handle_initialize(id, req.params),
            "ping" => JsonRpcResponse::ok(id, json!({})),
            "tools/list" => self.handle_tools_list(id),
            "tools/call" => self.handle_tools_call(id, req.params),
            other => JsonRpcResponse::err(
                id,
                ERR_METHOD_NOT_FOUND,
                format!("method `{other}` is not supported by inspector-clouseau MCP server"),
            ),
        };
        Some(response)
    }

    fn handle_initialize(&self, id: Value, params: Option<Value>) -> JsonRpcResponse {
        let requested_version = params
            .and_then(|p| serde_json::from_value::<InitializeParams>(p).ok())
            .and_then(|p| p.protocol_version);
        let negotiated = negotiate_protocol_version(requested_version.as_deref());
        JsonRpcResponse::ok(
            id,
            json!({
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": {
                        "listChanged": false
                    }
                },
                "serverInfo": {
                    "name": "inspector-clouseau",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "instructions": SERVER_INSTRUCTIONS
            }),
        )
    }

    fn handle_tools_list(&self, id: Value) -> JsonRpcResponse {
        let tools = list_tools(&self.config);
        JsonRpcResponse::ok(id, json!({ "tools": tools }))
    }

    fn handle_tools_call(&mut self, id: Value, params: Option<Value>) -> JsonRpcResponse {
        let Some(params_val) = params else {
            return JsonRpcResponse::err(
                id,
                ERR_INVALID_PARAMS,
                "missing `params` object for `tools/call`",
            );
        };
        let call: CallToolParams = match serde_json::from_value(params_val) {
            Ok(c) => c,
            Err(e) => {
                return JsonRpcResponse::err(
                    id,
                    ERR_INVALID_PARAMS,
                    format!("invalid `tools/call` params: {e}"),
                );
            }
        };
        let args = call.arguments.unwrap_or_else(|| json!({}));
        match dispatch_tool(&call.name, args, &self.config, &mut self.engine) {
            ToolDispatchResult::Executed(result) => match serde_json::to_value(result) {
                Ok(val) => JsonRpcResponse::ok(id, val),
                Err(e) => JsonRpcResponse::err(
                    id,
                    crate::protocol::ERR_INTERNAL_ERROR,
                    format!("failed to serialize tool result: {e}"),
                ),
            },
            ToolDispatchResult::UnknownTool(msg) => {
                JsonRpcResponse::err(id, ERR_INVALID_PARAMS, msg)
            }
        }
    }

    /// Run the bounded newline-delimited JSON-RPC 2.0 stdio loop until EOF.
    ///
    /// Enforces a hard per-line cap of `MAX_JSON_INPUT_BYTES` (+1 sentinel byte) so an
    /// adversarial or runaway client cannot trigger unbounded memory allocation.
    pub fn serve_stdio<R: BufRead, W: Write>(
        &mut self,
        mut reader: R,
        mut writer: W,
    ) -> io::Result<()> {
        let mut buf: Vec<u8> = Vec::with_capacity(4096);
        loop {
            buf.clear();
            let oversized = read_bounded_line(&mut reader, &mut buf, MAX_JSON_INPUT_BYTES)?;
            if buf.is_empty() && !oversized {
                break;
            }
            let response = if oversized {
                Some(JsonRpcResponse::err(
                    Value::Null,
                    ERR_PARSE_ERROR,
                    format!(
                        "JSON-RPC frame exceeds maximum allowed size of {MAX_JSON_INPUT_BYTES} bytes"
                    ),
                ))
            } else {
                match std::str::from_utf8(&buf) {
                    Ok(line) => self.handle_message(line),
                    Err(_) => Some(JsonRpcResponse::err(
                        Value::Null,
                        ERR_PARSE_ERROR,
                        "JSON-RPC frame is not valid UTF-8",
                    )),
                }
            };

            if let Some(resp) = response
                && let Ok(serialized) = serde_json::to_string(&resp)
            {
                writer.write_all(serialized.as_bytes())?;
                writer.write_all(b"\n")?;
                writer.flush()?;
            }
        }
        Ok(())
    }
}

/// Read a single `\n`-terminated line up to `max_bytes`, discarding any trailing bytes if oversized.
///
/// Returns `Ok(true)` if the line exceeded `max_bytes`, `Ok(false)` otherwise.
fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<bool> {
    let mut oversized = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            break;
        }
        if let Some(newline_pos) = available.iter().position(|&b| b == b'\n') {
            let chunk = &available[..=newline_pos];
            if !oversized {
                if out.len() + chunk.len() > max_bytes {
                    oversized = true;
                } else {
                    out.extend_from_slice(chunk);
                }
            }
            let consume_len = newline_pos + 1;
            reader.consume(consume_len);
            break;
        } else {
            let chunk_len = available.len();
            if !oversized {
                if out.len() + chunk_len > max_bytes {
                    oversized = true;
                } else {
                    out.extend_from_slice(available);
                }
            }
            reader.consume(chunk_len);
        }
    }
    Ok(oversized)
}
