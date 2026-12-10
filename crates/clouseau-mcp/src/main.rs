#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Stdio MCP server binary for Inspector Clouseau (`clouseau-mcp`).

use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
#[cfg(feature = "sealed-reporting")]
use clouseau_mcp::read_witness_auth_key_file;
use clouseau_mcp::{ClouseauMcpServer, McpServerConfig, resolve_optional_master_secret};

#[derive(Debug, Parser)]
#[command(
    name = "clouseau-mcp",
    version,
    about = "Inspector Clouseau MCP server (strictly read-only, stdio JSON-RPC 2.0, zero inbound sockets)."
)]
struct Cli {
    /// Environment variable name holding the master secret (defaults to `CLOUSEAU_MASTER_SECRET`
    /// if set).
    #[arg(long, value_name = "VAR")]
    secret_env: Option<String>,

    /// Path to a `0400`/`0600` file containing the master secret (max 4096 bytes).
    #[arg(long, value_name = "PATH")]
    secret_file: Option<PathBuf>,

    /// Path to a `0400`/`0600` file containing a 32-byte raw or 64-hex `WitnessAuthKey`
    /// for `clouseau_witness_verify` (`sealed-reporting` feature).
    #[cfg(feature = "sealed-reporting")]
    #[arg(long, value_name = "PATH")]
    witness_auth_key_file: Option<PathBuf>,

    /// Explicitly expose and enable `clouseau_canary_mint`. Only enable for trusted orchestrator
    /// apps — never when an untrusted AI agent is the MCP client.
    #[arg(long, default_value_t = false)]
    allow_canary_mint: bool,

    /// Explicitly permit callers to request `redacted: false` on audit tools.
    #[arg(long, default_value_t = false)]
    allow_unredacted: bool,
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    let master_secret =
        resolve_optional_master_secret(cli.secret_env.as_deref(), cli.secret_file.as_deref())
            .map_err(|e| e.to_string())?;

    #[cfg(feature = "sealed-reporting")]
    let witness_auth_key = match cli.witness_auth_key_file.as_deref() {
        Some(path) => Some(read_witness_auth_key_file(path).map_err(|e| e.to_string())?),
        None => None,
    };

    let config = McpServerConfig {
        master_secret,
        #[cfg(feature = "sealed-reporting")]
        witness_auth_key,
        allow_canary_mint: cli.allow_canary_mint,
        allow_unredacted: cli.allow_unredacted,
    };

    let mut server = ClouseauMcpServer::new(config).map_err(|e| e.to_string())?;
    let stdin = io::stdin();
    let stdout = io::stdout();
    server
        .serve_stdio(stdin.lock(), stdout.lock())
        .map_err(|e| format!("stdio transport error: {e}"))
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("clouseau-mcp error: {msg}");
            ExitCode::FAILURE
        }
    }
}
