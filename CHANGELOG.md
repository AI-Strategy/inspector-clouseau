# Changelog

All notable changes to `inspector-clouseau` are documented in this file.

## [Unreleased]

### Added
- **Chaos Patrol v2 (`sampler`, `patrol`)**: Added `StumbleOracle` trait (`HmacVrfOracle` alias), `ChaosSchedulePolicy::TruncatedExponential` memoryless bounded inter-arrival scheduling, `BurstDoubleTapConfig` rare follow-up patrols, `compute_chaos_patrol_delay_ms`, `perturbed_surface_weights` (floor `>= 10`, sum `== 100`), `ClouseauInspectionSurface::from_weighted_ticket_with_weights`, and `LowVolumePatrolConfig::truncated_exponential(...)` / `with_burst_double_tap(...)`.
- **Stealth Canaries & Periodic Rotation (`canaries`, `InspectorClouseauEngine`)**: Added `CanaryFormat` (`LegacyPrefixed`, `ProviderShapedApiKey`, `RealisticInternalUri`, `DomainDocumentMarker`), `CanaryRotationPolicy` (7-day default TTL + 24-hour grace window), `CanaryRotationRecord`, `InspectorClouseauEngine::plant_formatted_canary`, and `InspectorClouseauEngine::rotate_expired_canaries`. Hardened `scan_outbound_payload` to scan active and grace-window decoys, detect `double_url_encoded` and `normalized_split` smuggling, and raise the Base64 candidate cap to `32_768` bytes.
- **"Cato Surprise Attack" Synthetic Chaos Drills (`drill`, `clouseau drill`)**: Added `CatoDrillScenario`, `CatoDrillCaseResult`, `CatoDrillReport`, and `run_cato_surprise_drill` covering all 6 synthetic attack surfaces (`NumericSmoothTalk`, `PhantomAndTamperedCitation`, `CanaryExfiltrationSmuggling`, `DishonestLiveBannerAndDormantGrant`, `TrajectorySalamiDrift`, `UnicodeSleeperDateShift`) plus `FullSuite` in an air-gapped ephemeral engine, exposed via zero-config `clouseau drill --scenario <...>`.
- **Shared Canonical Log & Incident Plane Sink (`incident`)**: Added `SharedIncidentEnvelope`, `OtelRegionAnnotation`, `SharedIncidentSink`, `InMemorySharedIncidentSink`, `JsonlSharedIncidentSink`, and `SeverityRoutedIncidentSink` (`S0CriticalSafety` urgent vs. `S2Operational` operational routing).
- **Bounded Clue-Correlation Engine & Hybrid Breadcrumb Chaos Walk (`clues`)**: Added `WeakClue`, `BoundedClueWindow`, `BoundedClueGraph`, `ClueGraphConfig`, `ClueEntityKey`, `ClueCorrelationSnapshot`, `CluePruneReport`, `HybridWalkMode`, `HybridWalkSelection`, `MAX_CLUE_RISK_BPS`, `MIN_UNGUIDED_CHAOS_FLOOR_BPS`, `clue_verdict_of_score`, `verdict_join`, and `correlate_with_literal` matching `proofs/ClouseauKernel/ClueCorrelation.lean` with LRU node eviction, FIFO causal edges, TTL pruning, anti-distraction `per_actor_heat_cap_bps`, and a hard `>= 70%` pure unguided VRF chaos floor.
- **Zero-Privilege Passive Roaming Sensors (`sensor`)**: Added strictly read-only `ClueSensor` trait (`ClueObservation`, `SensorQuery`) gated by `ClouseauMagnifyingGlass` plus built-in `FileHashDriftSensor`, `JsonlAuditTailSensor`, and `CoreSecurityReconciliationSensor` (`CoreSecurityClaim`) with bounded file/tail reads.
- **Deterministic Zero-ML Statistical Outlier Detectors (`outliers`)**: Added pure-integer, `i128::MIN`/`i128::MAX`-safe `NumericOutlierDetector` (Median + MAD with zero-MAD fallback), `CardinalityBurstDetector`, and `QuietHourActivityDetector` (including UTC midnight wrap-around ranges) emitting explainable `OutlierFinding`s (`OutlierKind`).
- **Durable Append-Only WORM WAL Store (`storage`)**: Added `WormLedgerStore` trait, crash-safe `fsync`-backed `JsonlFsyncWormStore` with atomic monotonic delivery watermark (`ack_up_to`, `acked_watermark`, `pending_unacked`, `verify_stored_chain`), and `InMemoryWormStore`.

### Testing
- Added comprehensive Phase 1 integration tests in `tests/phase1_features.rs` covering Chaos Patrol v2 scheduling & Tokio paused-time patrols, stealth canary formatting & 7-day rotation/grace-window lifecycle, air-gapped Cato Surprise Drills & `clouseau drill` CLI JSON output, and shared incident sink routing & JSONL persistence.
- Added end-to-end Phase 2 integration tests in `tests/phase2_roaming_clues.rs` covering the full independent roaming pipeline (sensors -> outlier detectors -> `BoundedClueGraph` hybrid chaos walk -> `InspectorClouseauEngine::stumble_and_inspect` -> `JsonlFsyncWormStore` persistence & reload -> `SharedIncidentSink` emission & watermark replay), Lean 4 clue-correlation conformance checks, anti-distraction actor heat capping, and on-disk WORM WAL tamper detection.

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
