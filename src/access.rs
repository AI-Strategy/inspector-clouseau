//! Human-Only Sovereign Auditor Access Guard (`access`).
//!
//! Ensures autonomous agents, bots, delegated machine tokens, and tenant-scoped callers
//! cannot inspect Clouseau's VRF schedule, secret keys, canary vault, or case ledger.

use serde::{Deserialize, Serialize};

use crate::ClouseauError;

/// Canonical auditor role for controlling Inspector Clouseau's schedule, canary vault, and ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditorRole {
    /// Sovereign human administrator authorized to inspect Clouseau's vault and VRF proofs.
    SecurityAdmin,
    /// Platform operator (read/write operational access, forbidden from Clouseau controls).
    Operator,
    /// Read-only dashboard viewer (forbidden from Clouseau controls).
    Viewer,
    /// Autonomous AI agent or service account (strictly forbidden from Clouseau controls).
    AutonomousAgent,
}

impl AuditorRole {
    #[must_use]
    pub const fn is_authorized_human_auditor(self) -> bool {
        matches!(self, Self::SecurityAdmin)
    }
}

/// Verifies that a caller inspecting Clouseau's ledger, schedule, or canary vault is a verified
/// human `SecurityAdmin` and NEVER an autonomous agent, machine principal, or tenant-scoped caller.
pub fn verify_human_auditor(
    caller_role: AuditorRole,
    caller_subject: &str,
    is_machine_or_delegated: bool,
    has_tenant_scope: bool,
) -> Result<(), ClouseauError> {
    let lower = caller_subject.trim().to_ascii_lowercase();
    let forbidden_prefixes = [
        "agent_",
        "agent-",
        "machine_",
        "machine-",
        "autonomous_",
        "bot_",
        "bot-",
        "svc_",
        "service_",
        "llm_",
    ];
    let is_agent_subject = lower.is_empty()
        || forbidden_prefixes.iter().any(|p| lower.starts_with(p))
        || lower.contains(":agent:")
        || lower.contains("/agent/")
        || lower.contains(":bot:")
        || lower.contains("/bot/");

    if !caller_role.is_authorized_human_auditor()
        || is_machine_or_delegated
        || has_tenant_scope
        || is_agent_subject
    {
        return Err(ClouseauError::UnauthorizedCaller {
            caller_role,
            caller_subject: caller_subject.to_string(),
        });
    }
    Ok(())
}
