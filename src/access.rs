//! Human-Only Sovereign Auditor Access Guard (`access`).
//!
//! Ensures autonomous agents, bots, delegated machine tokens, and tenant-scoped callers
//! cannot inspect Clouseau's VRF schedule, secret keys, canary vault, or case ledger.
//! Issues an unforgeable zero-sized [`HumanAuditorWitness`] capability token upon verification.

use serde::{Deserialize, Serialize};

use crate::{ClouseauError, is_suspicious_unicode_backdoor_trigger_codepoint};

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

/// Unforgeable zero-sized proof (`size_of == 0`) that a sovereign human `SecurityAdmin`
/// passed [`authorize_human_auditor`].
///
/// Deliberately omits `Clone`, `Copy`, `Default`, `Serialize`, and `Deserialize` so callers
/// cannot fabricate, persist, or duplicate capability tokens across trust boundaries.
#[derive(Debug)]
pub struct HumanAuditorWitness {
    _sealed: (),
}

/// Authorizes a sovereign human `SecurityAdmin` and issues an unforgeable [`HumanAuditorWitness`].
///
/// Rejects:
/// - Non-`SecurityAdmin` roles, delegated/machine tokens, and tenant-scoped callers
/// - Empty subjects, control characters, or invisible/zero-width trigger codepoints
/// - Agent/bot/service prefixes (normalized with NFKC + UTS #39 skeleton when `hardened-unicode`
///   is enabled)
pub fn authorize_human_auditor(
    caller_role: AuditorRole,
    caller_subject: &str,
    is_machine_or_delegated: bool,
    has_tenant_scope: bool,
) -> Result<HumanAuditorWitness, ClouseauError> {
    let has_forbidden_chars = caller_subject
        .chars()
        .any(|ch| ch.is_control() || is_suspicious_unicode_backdoor_trigger_codepoint(ch));

    #[cfg(feature = "hardened-unicode")]
    let lower = crate::unicode_norm::normalize_ascii_lower_for_security(caller_subject.trim());
    #[cfg(not(feature = "hardened-unicode"))]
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
    let is_agent_subject = has_forbidden_chars
        || lower.is_empty()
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
    Ok(HumanAuditorWitness { _sealed: () })
}

/// Verifies that a caller inspecting Clouseau's ledger, schedule, or canary vault is a verified
/// human `SecurityAdmin` and NEVER an autonomous agent, machine principal, or tenant-scoped caller.
///
/// Prefer [`authorize_human_auditor`] to obtain an unforgeable [`HumanAuditorWitness`] capability.
pub fn verify_human_auditor(
    caller_role: AuditorRole,
    caller_subject: &str,
    is_machine_or_delegated: bool,
    has_tenant_scope: bool,
) -> Result<(), ClouseauError> {
    authorize_human_auditor(
        caller_role,
        caller_subject,
        is_machine_or_delegated,
        has_tenant_scope,
    )
    .map(|_| ())
}
