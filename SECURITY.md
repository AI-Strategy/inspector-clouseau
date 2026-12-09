# Security Policy

## Threat Model & Core Invariants

`inspector-clouseau` is designed under a **zero-trust, strictly read-only** security model:

1. **Read-Only Witness (`ClouseauMagnifyingGlass`)**: The auditing engine never mutates target databases, feature flags, or production state. `ClouseauMagnifyingGlass` omits `Deserialize` so external callers cannot forge capability flags.
2. **Separation of Detection & Remediation**: Downstream self-healing or containment (`responder`) is strictly decoupled from detection (`InspectorClouseauEngine`).
3. **Secret Isolation**: Keep the master VRF and canary secret strictly outside the read scope of any AI agent, LLM context window, or autonomous worker.
4. **No Unsafe Code & Panic-Free Production**: `#![forbid(unsafe_code)]` and `deny(clippy::unwrap_used, clippy::expect_used)` are enforced crate-wide.

## Reporting a Vulnerability

Please do not open public GitHub issues for security vulnerabilities. Report suspected vulnerabilities privately to the repository maintainers with:

- A minimal reproduction or failing test case
- Impact assessment (e.g., canary bypass, VRF predictability, WORM hash-chain collision, or persuasion-scrubbing bypass)
- Suggested remediation if available
