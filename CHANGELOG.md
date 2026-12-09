# Changelog

All notable changes to `inspector-clouseau` are documented in this file.

## [0.2.0] - 2026-12-09

### Security
- **Canary-Before-Scrubbing Fix**: Scan raw `reported_agent_json` and `outbound_egress_sample` against `CanaryTrapVault` *before* `scrub_persuasive_prose` redacts `"reasoning"`, `"explanation"`, and `"narrative"` fields, closing a bypass where honeytokens could be smuggled inside scrubbed prose.
- **Log Redaction of Schedules & Trap Locations**: Removed `next_sleep_ms`, `next_stumble_delay_ms`, and `planted_location` from `tracing` logs so Tier A/B log readers cannot predict patrol wake windows or avoid planted decoys.
- **VRF-Seeded & VRF-Jittered Patrol Fallbacks**: Seeded initial patrol delay from the engine's VRF sampler (replacing unkeyed wall-clock modulo) and replaced fixed fallback delays on empty candidate pools or inspection errors with VRF-jittered delays clamped to `>= MIN_LOW_VOLUME_BASE_DELAY_MS` (with structured warning logs on error).
- **Full-Field Receipt Hash Coverage & `i128::MIN` Overflow Protection**: Expanded `ClouseauCaseFileReceipt::compute_hashes()` to bind all immutable receipt fields (`schema_version`, `classification`, `mutation_authority_disabled`, `next_stumble_delay_ms`, `escalation_alert`, etc.), added `epoch_ms` to `ClouseauStumbleDraw`, zeroized temporary subkey buffers on engine initialization, enforced an engine-policy `numeric_tolerance` cap, and switched discrepancy math to `abs_diff` so `i128::MIN` can never overflow or panic.
- **CLI Secret Hardening (`clouseau`)**: Added `CLOUSEAU_MASTER_SECRET` / `--secret-env`, `--secret-file`, and `--secret-stdin` backed by `zeroize::Zeroizing<String>`; deprecated `--secret` in `argv` with a `stderr` warning while keeping `stdout` pure JSON.

### Changed
- **Manifest Cleanup**: Removed redundant `homepage` entry from `Cargo.toml` to resolve the `cargo::redundant_homepage` warning.
- **Documentation**: Updated `SECURITY.md` with Independent System / Shared Incident Plane positioning, Tier A vs. Tier B/C trust boundaries, and secret provisioning best practices; updated `docs/ROADMAP_v1.0.md` with the approved 4-phase SOTA roadmap.

### Testing
- Added regression tests covering canary smuggling inside `"reasoning"`, URL-encoded and case-folded canary detection, `i128::MIN` vs. `i128::MAX` overflow safety and `numeric_tolerance` clamping, receipt alert/delay tamper detection, Tokio paused-time patrol jitter/shutdown behavior, end-to-end CLI integration tests (`tests/cli_integration.rs`), and runnable library doctests.

## [0.1.0] - 2026-12-09

### Added
- Standalone Apache-2.0 Rust library (`inspector-clouseau`) with zero proprietary dependencies.
- `KeyedDrunkenWalkSampler`: HMAC-SHA256 VRF random-walk surface & candidate selection with constant-time proof verification and low-volume cadence scaling.
- `ReasoningBlindedLiteralVerifier`: Persuasion-scrubbing literal verifier across 5 orthogonal surfaces (numeric ledger vs. summary, citation fidelity & taint laundering, canary honeytoken egress, dormant corner hygiene & banner honesty, and trajectory salami-slicing drift).
- `CanaryTrapVault`: Multi-encoding honeytoken scanner (literal, case-folded, URL-encoded, hex, Base64).
- `ClouseauCaseLedger`: Tamper-evident SHA-256 + BLAKE3 hash-chained WORM case receipts with structured alert severity and deterministic diagnostic fingerprinting.
- `scrub_unicode_triggers_and_probe_date_shift_reversible`: Reversible invisible Unicode trigger scrubber and counterfactual `+/-365d` sleeper-agent probe.
- `responder`: Decoupled deterministic self-healing and containment plan generator preserving Clouseau's read-only witness.
- `patrol` (optional `async-patrol` feature): Low-volume Tokio background patrol loop (`30m–60.6m` default VRF-jittered window) with graceful shutdown.
- `clouseau` (optional `cli` feature): Machine-first JSON CLI binary.
