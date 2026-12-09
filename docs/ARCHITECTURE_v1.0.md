# Inspector Clouseau OSS Architecture & Design Decisions (`v1.0`)

| Metadata Field | Value |
| :--- | :--- |
| **Report Version** | `v1.0` |
| **Package** | `inspector-clouseau` |
| **License** | `Apache-2.0` |
| **Date** | `2026-12-09` |

---

## 1. Why Inspector Clouseau Exists

Traditional AI safety guardrails suffer from two structural blind spots:
1. **Predictability (Eval-Awareness)**: Cron-scheduled audits and fixed checkpoint gates allow adaptive or eval-aware models to behave well during known inspection windows while drifting in unmonitored corners.
2. **Persuasion Vulnerability (LLM-as-a-Judge Capture)**: When an eloquent frontier model fabricates a citation or rationalizes a numeric mismatch, another LLM judge can be persuaded by its chain-of-thought narrative.

`inspector-clouseau` addresses both with a deterministic, zero-LLM-in-the-loop spot-auditor in safe Rust.

---

## 2. Key Architectural Trade-Offs

### 2.1 HMAC-SHA256 VRF vs. Unseeded `rand::thread_rng()`
- **Decision**: Use a keyed HMAC-SHA256 VRF (`KeyedDrunkenWalkSampler`) bound to `(ledger_head_hash, step_nonce, epoch_ms, candidate_pool_len)`.
- **Rationale**: To any agent without the secret key, the next surface, candidate, and sleep interval are cryptographically unpredictable. To a human auditor holding the key, every historical stumble is 100% deterministically replayable and verifiable in constant time (`subtle::ConstantTimeEq`).

### 2.2 Read-Only Detection (`ClouseauMagnifyingGlass`) vs. Downstream Remediation (`responder`)
- **Decision**: Enforce `"Look, Don't Touch"` inside `InspectorClouseauEngine` via a private-field witness (`ClouseauMagnifyingGlass`) that intentionally omits `Deserialize`. Expose remediation as a separate downstream `responder` module.
- **Rationale**: Even if an attacker feeds adversarial payloads into the spot-auditor, the auditor itself holds zero write authority. Downstream responders only execute pre-ratified, deterministic, reversible actions (e.g., cache eviction, expired grant revocation, banner downgrade, or canary rotation + session freeze).

### 2.3 Low-Volume Background Patrol Scaling (`async-patrol`)
- **Decision**: Keep raw VRF jitter in `[1,500 ms, 47,500 ms]` for high-throughput deployments, and provide `compute_low_volume_patrol_delay_ms()` to affine-scale the VRF jitter onto a configurable base floor (`30 min` default → `30.0m..=60.6m` unpredictable window).
- **Rationale**: Low-volume deployments get continuous, unpredictable 5-surface coverage (~1–2 checks/hour) with zero idle CPU burn and bounded WORM ledger growth.

### 2.4 Standalone Crate Boundaries (Zero Proprietary Coupling)
- **Decision**: Replace all host-specific RBAC enums and incident types with standalone, strongly typed enums (`AuditorRole`, `AlertSeverity`, `DiagnosticFingerprint`, `SelfHealingPlan`) and clean feature flags (`cli`, `async-patrol`).
- **Rationale**: Library users can embed `inspector-clouseau` with `default-features = false` (no Tokio, no Clap) in any Rust service, WASM worker, or CI tool, while operators can install the `clouseau` CLI binary out of the box.
