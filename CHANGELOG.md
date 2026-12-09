# Changelog

All notable changes to `inspector-clouseau` are documented in this file.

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
