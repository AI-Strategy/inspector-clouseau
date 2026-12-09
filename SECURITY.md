# Security Policy

## Architectural Positioning: Independent System, Shared Incident Plane

`inspector-clouseau` operates as an **independent, out-of-band integrity witness** that emits signed evidence into a shared canonical log and incident plane:

- **Not Core Security**: Inspector Clouseau does not replace IAM, WAFs, SIEMs, runtime sandboxes, or primary security controls. It is an orthogonal chaos-auditing witness designed to catch subtle drift, sleeper triggers, persuasion attacks, and canary exfiltration that primary controls miss.
- **Zero Shared Fate & Zero Shared Credentials**: Clouseau maintains its own master secret, VRF state, and execution lifecycle, completely decoupled from core security infrastructure and agent credentials. A compromise of an AI agent or primary service credential must not grant control over Clouseau's sampling schedule or canary vault.
- **Zero Inbound Network / API Surface**: Clouseau exposes no inbound listening sockets, control-plane RPCs, or HTTP endpoints. Adversaries cannot query its schedule, disable patrols, or inject commands over the network.
- **Strictly Read-Only Pull + Signed Receipt Emission**: Clouseau pulls target state strictly read-only and emits tamper-evident, hash-chained WORM receipts (`ClouseauCaseFileReceipt`) into the shared canonical log and incident plane. Downstream remediation (`responder`) consumes receipts independently.

## Threat Model & Trust Boundaries (Tier A vs. Tier B/C)

| Threat Tier | Adversary Capabilities | Defense Posture & Deployment Mode |
| :--- | :--- | :--- |
| **Tier A** *(Compromised AI Agent / Prompt Injection)* | Persuasive prose, sycophancy, citation laundering, salami-slicing numeric drift, invisible Unicode / date-shift sleeper triggers, honeytoken smuggling inside reasoning fields. | **In-process library mode (`v0.1.x`)**: Defended by `ReasoningBlindedLiteralVerifier`, canary-before-scrubbing scanning, HMAC-SHA256 VRF unpredictability, `ClouseauMagnifyingGlass` read-only witness, and full-field WORM receipt hashing. |
| **Tier B / C** *(Host-Level Compromise / Malicious Insider)* | Killing the Clouseau process, dropping or selectively suppressing outbound alert egress, scraping process RAM for the master secret or canary vault, tampering with local logs. | **Out-of-process breach-hardened mode (Phase 3)**: Requires OS/enclave zero-inbound isolation, constant-shape encrypted reporting (`Noise_IK`), and an external `clouseau-witness` dead-man's switch to detect suppression or termination. |

> **Important**: Running `inspector-clouseau` as an in-process library defends against **Tier A** threats only. If your threat model includes **Tier B/C** adversaries with host or root access, isolate Clouseau out-of-process with independent credentials and external liveness verification (see [`docs/ROADMAP_v1.0.md`](docs/ROADMAP_v1.0.md)).

## Core Invariants

1. **Read-Only Witness (`ClouseauMagnifyingGlass`)**: The auditing engine never mutates target databases, feature flags, or production state. `ClouseauMagnifyingGlass` omits `Deserialize` so external callers cannot forge capability flags.
2. **Separation of Detection & Remediation**: Downstream self-healing or containment (`responder`) is strictly decoupled from detection (`InspectorClouseauEngine`).
3. **Secret Isolation & Log Hygiene**: Keep the master VRF and canary secret strictly outside the read scope of any AI agent, LLM context window, or autonomous worker. Patrol schedules (`next_sleep_ms`, `next_stumble_delay_ms`) and planted canary locations are redacted from operational logs.
4. **No Unsafe Code & Panic-Free Production**: `#![forbid(unsafe_code)]` and `deny(clippy::unwrap_used, clippy::expect_used)` are enforced crate-wide.

## Secret Provisioning Best Practices

When running the `clouseau` CLI, **never pass master secrets via `--secret` in command-line arguments** (`argv` is visible in `/proc/<pid>/cmdline`, `ps`, shell history, and audit logs). Prefer one of the following hardened input channels:

- **Environment variable (default)**: Export `CLOUSEAU_MASTER_SECRET` (or pass `--secret-env <VAR>`) from your secret manager or CI vault.
- **Secret file**: Pass `--secret-file <PATH>` pointing to a `0400`/`0600` tmpfs or secret-mounted file.
- **Standard input**: Pipe the secret via `--secret-stdin` from a secret manager CLI without touching disk or `argv`.

The legacy `--secret` flag is deprecated and emits a warning to `stderr` when used. Resolved secrets are held in `Zeroizing<String>` memory and cleared on drop.

## Reporting a Vulnerability

Please do not open public GitHub issues for security vulnerabilities. Report suspected vulnerabilities privately to the repository maintainers with:

- A minimal reproduction or failing test case
- Impact assessment (e.g., canary bypass, VRF predictability, WORM hash-chain collision, or persuasion-scrubbing bypass)
- Suggested remediation if available
