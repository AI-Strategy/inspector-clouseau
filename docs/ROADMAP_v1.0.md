# Inspector Clouseau — Operations Guide & SOTA Roadmap (`v1.0`)

| Metadata Field | Value |
| :--- | :--- |
| **Document Version** | `v1.0` |
| **Date** | `2026-12-09` |
| **Architecture** | Independent System, Shared Incident Plane |
| **Release Track** | Phase 0 (`v0.1.1`) -> Phase 1 (`v0.2.0`) -> Phase 2 -> Phase 3 |

---

## 1. Running Low-Volume Unpredictable Patrols (`v0.1.x`)

`inspector-clouseau` supports three execution modes depending on your workload volume:

1. **Low-Volume Autonomous Background Patrol (`async-patrol` feature)**:
   - Uses `LowVolumePatrolConfig` + `spawn_low_volume_patrol(...)`.
   - Default cadence: **30.0 to 60.6 minutes** between VRF-jittered stumbles (~1–2 random checks per hour, zero CPU while sleeping).
   - For ultra-low-volume workloads, raise `base_delay_ms` (e.g., `7_200_000` for a 2-hour floor or `10_800_000` for a 3-hour floor).
2. **On-Demand Spot-Stumble via CLI (`cli` feature)**:
   - Provide the master secret via `CLOUSEAU_MASTER_SECRET`, `--secret-file <PATH>`, or `--secret-stdin` (avoid passing `--secret` in `argv`):
     ```bash
     CLOUSEAU_MASTER_SECRET="..." clouseau stumble --candidates-file ./candidates.json
     ```
3. **Embedded Library Mode (`default-features = false`)**:
   - Call `InspectorClouseauEngine::stumble_and_inspect(...)` directly inside any Rust service with zero async runtime dependencies (Tier A defense posture).

---

## 2. Approved 4-Phase SOTA Evolution Roadmap

Inspector Clouseau evolves as an **independent, zero-inbound integrity witness** that shares only the canonical log and incident plane with downstream responders—never sharing fate, runtime credentials, or mutation authority with core security or monitored agents.

### Phase 0 (`v0.1.1`) — Security Hardening & Verification Baseline
*Focus: Close Tier A bypasses, eliminate timing/log side-channels, harden CLI secret handling, and establish end-to-end verification.*

- **Canary-Before-Scrubbing**: Scan raw serialized `reported_agent_json` and `outbound_egress_sample` before `scrub_persuasive_prose` redacts reasoning/narrative fields.
- **Log Redaction**: Strip `next_sleep_ms`, `next_stumble_delay_ms`, and `planted_location` from operational logs.
- **VRF-Seeded & VRF-Jittered Patrols**: Seed initial patrol delay from the VRF sampler and use VRF-jittered fallback delays (`>= MIN_LOW_VOLUME_BASE_DELAY_MS`) on empty pools or inspection errors.
- **Receipt & Arithmetic Integrity**: Cover all immutable fields in `ClouseauCaseFileReceipt::compute_hashes()`, embed `epoch_ms` in `ClouseauStumbleDraw`, zeroize temporary subkey buffers, cap `numeric_tolerance` via engine policy, and use overflow-free `abs_diff` (`i128::MIN` safe).
- **Hardened CLI Secrets**: Support `CLOUSEAU_MASTER_SECRET` / `--secret-env`, `--secret-file`, and `--secret-stdin` with `Zeroizing<String>` storage; deprecate `--secret` in `argv`.
- **Verification Suite**: Expand regression tests (canary-in-reasoning, URL-encoded/case-folded canaries, `i128::MIN` clamping, receipt tampering, Tokio paused-time patrol tests), end-to-end CLI integration tests, and runnable doctests.

### Phase 1 (`v0.2.0`) — Chaos Patrol v2, Stealth Canaries, Shared Incident Sink & Cato Drills
*Focus: Elevate operational unpredictability, decoy stealth, canonical observability, and continuous self-testing.*

- [x] **Chaos Patrol v2**: Multi-surface unpredictable walk enhancements with `StumbleOracle`/`HmacVrfOracle`, `ChaosSchedulePolicy::TruncatedExponential`, `BurstDoubleTapConfig`, and `perturbed_surface_weights`.
- [x] **Stealth Canaries**: Periodic decoy entropy rotation (7-day TTL + 24-hour grace window), realistic contextual honeytoken templates (`ProviderShapedApiKey`, `RealisticInternalUri`, `DomainDocumentMarker`), and hardened `double_url_encoded` / `normalized_split` egress scanning.
- [x] **Shared Canonical Log & Incident Sink**: Signed `SharedIncidentEnvelope` emission into the shared canonical log and incident plane (`InMemorySharedIncidentSink`, `JsonlSharedIncidentSink`, `SeverityRoutedIncidentSink`), with `OtelRegionAnnotation` Grafana/OTLP annotations, silent automated `S2Operational` routing, and urgent `S0CriticalSafety` alert routing.
- [x] **"Cato Surprise Attack" Synthetic Chaos Drills**: Air-gapped synthetic drill runner (`run_cato_surprise_drill` & `clouseau drill`) that injects controlled salami-slicing drift, tampered citations, sleeper triggers, and encoded/reasoning-smuggled decoy canaries into isolated ephemeral engines to continuously verify detection and containment coverage.
- [x] **Lean 4 Formal Security Kernel (`proofs/`)**: Machine-checked, zero-`sorry` Lean 4 proof suite (`ClouseauKernel/{Verdict,Numeric,Ledger,Access,DecisionsBridge,Merkle,ClueCorrelation}.lean`) plus executable conformance generator (`Conformance.lean` -> `proofs/conformance_vectors.json`) verifying canary-before-scrubbing precedence, verdict monotonicity, overflow-free `i128` arithmetic with capped tolerances, WORM hash-chain tamper-evidence, sealed `ClouseauMagnifyingGlass` / `verify_human_auditor` access gates, RFC 9162 domain-separated Merkle proofs, Phase 2 bounded clue-correlation invariants, and one-way advisory escalation (see [`docs/LEAN4_AND_DECISIONS_PLAN.md`](./LEAN4_AND_DECISIONS_PLAN.md)).
- [x] **Opt-In `clouseau-decisions` Companion Crate (`crates/clouseau-decisions/`)**: Isolated Cargo workspace adapter for calibrated `gemini-decision-1` advisory scoring (`ScoreQuestion` -> `trajectory_semantic_drift_bps`, multimodal UI/PDF provenance probes, single-pass batching `<= 1,000` questions) enforcing local canary egress blocking, reasoning-blinding pre-flight scrubbing, strict one-way escalation, and fail-safe degradation while keeping core `inspector-clouseau` 100% offline and zero-LLM; verified by Lean ↔ Rust conformance tests (`tests/lean_conformance.rs`) and an opt-in `#[ignore]` live smoke test (`tests/live_gemini_smoke.rs`).
- [ ] **Distribution**: `crates.io` publication and prebuilt GitHub Release binaries for Linux, macOS, and Windows.

### Phase 2 — Roaming Outlier & Bounded Clue-Correlation Engine + Durable WORM WAL
*Focus: Detect slow, distributed anomalies across surfaces while enforcing strict read-only boundaries and crash-safe WORM receipt durability.*

- [x] **Roaming Outlier & Passive Sensor Engine (`src/sensor.rs`, `src/outliers.rs`)**: Zero-privilege, strictly read-only `ClueSensor`s (`FileHashDriftSensor`, `JsonlAuditTailSensor`, `CoreSecurityReconciliationSensor`) gated by `ClouseauMagnifyingGlass`, paired with pure-integer zero-ML `NumericOutlierDetector` (Median + MAD, `i128::MIN`/`i128::MAX` safe), `CardinalityBurstDetector`, and `QuietHourActivityDetector`.
- [x] **Bounded Clue-Correlation Engine (`src/clues.rs`)**: Correlate weak, temporally separated clues in `BoundedClueWindow` and `BoundedClueGraph` with LRU node eviction, FIFO causal edges, TTL pruning, anti-distraction `per_actor_heat_cap_bps`, and a hard `>= 70%` pure unguided VRF chaos floor, matching `proofs/ClouseauKernel/ClueCorrelation.lean` theorem-for-theorem.
- [x] **Durable Append-Only WORM WAL Store (`src/storage.rs`)**: Crash-safe `fsync`-backed `JsonlFsyncWormStore` (`WormLedgerStore` trait + `InMemoryWormStore`) with on-disk hash-chain verification (`verify_stored_chain`) and atomic monotonic delivery watermarks (`ack_up_to` / `pending_unacked`) for post-crash incident replay.
- [ ] **OS-Enforced Read-Only Capabilities**: Pair compile-time `ClouseauMagnifyingGlass` invariants with OS/runtime-enforced read-only capability tokens and scoped read-only credentials so even a bug cannot mutate target state.

### Phase 3 — Breach-Hardened Zero-Inbound Isolation, Constant-Shape `Noise_IK` Reporting & External `clouseau-witness`
*Focus: Defend against Tier B/C adversaries (insider kill, selective egress drop, RAM scraping).*

- **Zero-Inbound Out-of-Process Isolation**: Run Clouseau in a dedicated, privilege-separated process/container/enclave with zero inbound listening sockets, independent secret provisioning, and zero shared fate with core security or monitored hosts.
- **Constant-Shape Encrypted Reporting (`Noise_IK`)**: Emit fixed-size, padded `Noise_IK`-encrypted frames (blending real receipts with chaff heartbeats) to defeat traffic analysis and prevent Tier B/C adversaries from selectively dropping `S0` alerts.
- **External `clouseau-witness` Dead-Man's Switch**: Independent external witness service that verifies signed receipt/heartbeat continuity and raises an out-of-band tamper alarm if Clouseau is killed, paused, or egress-blackholed.
