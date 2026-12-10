#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Configuration and hardened secret custody for `clouseau-mcp`.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

#[cfg(feature = "sealed-reporting")]
use inspector_clouseau::WitnessAuthKey;
use thiserror::Error;
use zeroize::Zeroizing;

/// Default environment variable inspected for the Clouseau master secret.
pub const DEFAULT_SECRET_ENV_VAR: &str = "CLOUSEAU_MASTER_SECRET";

/// Maximum allowed secret byte length (matches `clouseau` CLI).
pub const MAX_SECRET_BYTES: usize = 4096;

/// Errors raised while loading `clouseau-mcp` configuration or secrets.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum McpConfigError {
    #[error("conflicting secret sources provided: {0}")]
    ConflictingSecretSources(String),
    #[error("secret source error: {0}")]
    SecretLoad(String),
    #[error("secret exceeds maximum allowed size of {MAX_SECRET_BYTES} bytes ({label})")]
    SecretTooLarge { label: String },
    #[error("secret from {label} is empty")]
    EmptySecret { label: String },
    #[error("secret file {path} has overly permissive mode {mode:04o}; restrict to 0400 or 0600")]
    InsecureFilePermissions { path: String, mode: u32 },
    #[error("witness auth key error: {0}")]
    WitnessKey(String),
    #[error("invalid master secret: {0}")]
    InvalidMasterSecret(String),
}

/// Runtime security posture and key custody configuration for [`crate::ClouseauMcpServer`].
#[derive(Default)]
pub struct McpServerConfig {
    /// Optional server-held master secret for `clouseau_stumble`, `clouseau_canary_scan`,
    /// and (when explicitly enabled) `clouseau_canary_mint`. Never accepted via MCP tool arguments.
    pub master_secret: Option<Zeroizing<Vec<u8>>>,
    /// Optional explicit witness HMAC auth key for `clouseau_witness_verify`.
    #[cfg(feature = "sealed-reporting")]
    pub witness_auth_key: Option<WitnessAuthKey>,
    /// Explicitly allow exposing and calling `clouseau_canary_mint`.
    /// Disabled by default so untrusted AI agents cannot mint/read raw honeytokens.
    pub allow_canary_mint: bool,
    /// Explicitly allow callers to pass `redacted: false` on audit tools.
    /// Disabled by default to uphold interception-safe telemetry (`SECURITY.md`).
    pub allow_unredacted: bool,
}

impl std::fmt::Debug for McpServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut dbg = f.debug_struct("McpServerConfig");
        dbg.field("master_secret_configured", &self.master_secret.is_some());
        #[cfg(feature = "sealed-reporting")]
        dbg.field(
            "witness_auth_key_configured",
            &self.witness_auth_key.is_some(),
        );
        dbg.field("allow_canary_mint", &self.allow_canary_mint)
            .field("allow_unredacted", &self.allow_unredacted)
            .finish()
    }
}

/// Check that a secret file on Unix has no group/other permission bits (`mode & 0o077 == 0`).
#[cfg(unix)]
pub fn check_secret_file_permissions(path: &Path) -> Result<(), McpConfigError> {
    use std::os::unix::fs::PermissionsExt;
    let metadata = std::fs::metadata(path).map_err(|e| {
        McpConfigError::SecretLoad(format!(
            "failed to stat secret file {}: {e}",
            path.display()
        ))
    })?;
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(McpConfigError::InsecureFilePermissions {
            path: path.display().to_string(),
            mode,
        });
    }
    Ok(())
}

/// No-op permission check on non-Unix platforms (matches `clouseau` CLI).
#[cfg(not(unix))]
pub fn check_secret_file_permissions(_path: &Path) -> Result<(), McpConfigError> {
    Ok(())
}

/// Read a bounded UTF-8 secret from a reader, trimming surrounding whitespace and zeroizing raw buffers.
pub fn read_bounded_secret(
    reader: impl Read,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, McpConfigError> {
    let mut raw = Zeroizing::new(String::new());
    reader
        .take((MAX_SECRET_BYTES as u64) + 1)
        .read_to_string(&mut raw)
        .map_err(|e| McpConfigError::SecretLoad(format!("failed to read {label}: {e}")))?;
    if raw.len() > MAX_SECRET_BYTES {
        return Err(McpConfigError::SecretTooLarge {
            label: label.to_string(),
        });
    }
    let trimmed = Zeroizing::new(raw.trim().as_bytes().to_vec());
    if trimmed.is_empty() {
        return Err(McpConfigError::EmptySecret {
            label: label.to_string(),
        });
    }
    Ok(trimmed)
}

/// Resolve an optional master secret from `--secret-env`, `--secret-file`, or default `CLOUSEAU_MASTER_SECRET`.
///
/// Unlike the one-shot `clouseau` CLI, `clouseau-mcp` allows starting without a master secret so
/// stateless verification tools (`clouseau_status`, `clouseau_scrub_triggers`, `clouseau_verify_ledger`,
/// `clouseau_witness_verify` with Ed25519 pubkey, `clouseau_drill`) work out of the box.
pub fn resolve_optional_master_secret(
    secret_env: Option<&str>,
    secret_file: Option<&Path>,
) -> Result<Option<Zeroizing<Vec<u8>>>, McpConfigError> {
    if secret_env.is_some() && secret_file.is_some() {
        return Err(McpConfigError::ConflictingSecretSources(
            "specify at most one of --secret-env or --secret-file".to_string(),
        ));
    }

    if let Some(var_name) = secret_env {
        let raw = Zeroizing::new(std::env::var(var_name).map_err(|_| {
            McpConfigError::SecretLoad(format!(
                "secret environment variable `{var_name}` is not set or contains invalid UTF-8"
            ))
        })?);
        return parse_env_secret(&raw, &format!("env `{var_name}`")).map(Some);
    }

    if let Some(path) = secret_file {
        check_secret_file_permissions(path)?;
        let file = File::open(path).map_err(|e| {
            McpConfigError::SecretLoad(format!(
                "failed to open secret file {}: {e}",
                path.display()
            ))
        })?;
        return read_bounded_secret(file, &format!("secret file {}", path.display())).map(Some);
    }

    match std::env::var(DEFAULT_SECRET_ENV_VAR) {
        Ok(raw) => {
            let raw = Zeroizing::new(raw);
            if raw.trim().is_empty() {
                return Ok(None);
            }
            parse_env_secret(&raw, &format!("env `{DEFAULT_SECRET_ENV_VAR}`")).map(Some)
        }
        Err(_) => Ok(None),
    }
}

fn parse_env_secret(raw: &str, label: &str) -> Result<Zeroizing<Vec<u8>>, McpConfigError> {
    if raw.len() > MAX_SECRET_BYTES {
        return Err(McpConfigError::SecretTooLarge {
            label: label.to_string(),
        });
    }
    let trimmed = Zeroizing::new(raw.trim().as_bytes().to_vec());
    if trimmed.is_empty() {
        return Err(McpConfigError::EmptySecret {
            label: label.to_string(),
        });
    }
    Ok(trimmed)
}

/// Read a 32-byte raw or 64-hex `WitnessAuthKey` from a restricted file.
#[cfg(feature = "sealed-reporting")]
pub fn read_witness_auth_key_file(path: &Path) -> Result<WitnessAuthKey, McpConfigError> {
    check_secret_file_permissions(path)?;
    let file = File::open(path).map_err(|e| {
        McpConfigError::WitnessKey(format!(
            "failed to open witness auth key file {}: {e}",
            path.display()
        ))
    })?;
    let mut raw = Zeroizing::new(Vec::new());
    file.take((MAX_SECRET_BYTES as u64) + 1)
        .read_to_end(&mut raw)
        .map_err(|e| {
            McpConfigError::WitnessKey(format!(
                "failed to read witness auth key file {}: {e}",
                path.display()
            ))
        })?;
    if raw.len() > MAX_SECRET_BYTES {
        return Err(McpConfigError::SecretTooLarge {
            label: format!("witness auth key file {}", path.display()),
        });
    }
    if raw.len() == 32 {
        let arr: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| McpConfigError::WitnessKey("witness auth key must be 32 bytes".into()))?;
        return WitnessAuthKey::from_bytes(arr)
            .map_err(|e| McpConfigError::WitnessKey(e.to_string()));
    }
    let text = std::str::from_utf8(&raw).map_err(|_| {
        McpConfigError::WitnessKey(format!(
            "witness auth key file {} must contain 32 raw bytes or a 64-character hex string",
            path.display()
        ))
    })?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(McpConfigError::EmptySecret {
            label: format!("witness auth key file {}", path.display()),
        });
    }
    let decoded = Zeroizing::new(hex::decode(trimmed).map_err(|e| {
        McpConfigError::WitnessKey(format!(
            "witness auth key file {} is not valid 64-hex key material: {e}",
            path.display()
        ))
    })?);
    let arr: [u8; 32] = decoded.as_slice().try_into().map_err(|_| {
        McpConfigError::WitnessKey(format!(
            "witness auth key file {} decoded to {} bytes; expected 32 bytes",
            path.display(),
            decoded.len()
        ))
    })?;
    WitnessAuthKey::from_bytes(arr).map_err(|e| McpConfigError::WitnessKey(e.to_string()))
}

/// Helper struct representing CLI-provided secret paths prior to resolution.
#[derive(Debug, Clone, Default)]
pub struct SecretSources {
    pub secret_env: Option<String>,
    pub secret_file: Option<PathBuf>,
    #[cfg(feature = "sealed-reporting")]
    pub witness_auth_key_file: Option<PathBuf>,
}
