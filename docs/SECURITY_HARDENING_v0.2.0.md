# Inspector Clouseau — Security Hardening & Interception-Resistant Reporting (`v0.2.0`)

| Metadata Field | Value |
| :--- | :--- |
| **Document Version** | `v0.2.0` |
| **Package** | `inspector-clouseau` |
| **License** | `Apache-2.0` |
| **Date** | `2026-12-09` |
| **Safety Invariants** | `#![forbid(unsafe_code)]`, `deny(clippy::unwrap_used, clippy::expect_used)` |
| **Default Feature Set** | `default = ["cli", "async-patrol"]` (zero new default dependencies) |

---

## 1. Intent & Decision Record (ADR)

`inspector-clouseau` `v0.1.x` established a deterministic, zero-LLM spot-auditor defending against **Tier A** threats (persuasive agents, prompt injection, canary smuggling, and predictable audit schedules). `v0.2.0` hardens the parser, cryptography, and memory-custody boundaries by selectively borrowing proven security primitives from `webmcp-gate`, and introduces a four-layer interception-resistant reporting architecture that extends defense-in-depth toward **Tier B/C** adversaries (compromised hosts, malicious insiders, and shared observability pipeline interceptors).

All hardening preserves `inspector-clouseau`'s foundational constraints: **zero inbound network surface**, **strictly read-only inspection (`"Look, Don't Touch"`)**, **lean zero-dependency core (`default-features = false`)**, and **panic-free safe Rust**.

### 1.1 Borrowed `webmcp-gate` Primitives: Zero-Dep Core vs. Optional Features

| Layer / Feature Flag | Primitive & Module | Why It Was Borrowed |
| :--- | :--- | :--- |
| **Zero-Dep Core** (`default-features = false`) | **Strict I-JSON Parser** (`src/json_strict.rs`) | Closes duplicate-key smuggling (first-key vs. last-key parser differentials in `reported_agent_json` and `BTreeMap` fields), deep nesting DoS (`MAX_JSON_DEPTH = 32`), oversized payload DoS (`MAX_JSON_INPUT_BYTES = 4 MiB`, `MAX_JSON_OBJECT_KEYS = 10_000`), and trailing concatenated JSON (`{}{}`). Also caps `scrub_persuasive_prose` recursion depth to `<= 32`. |
| **Zero-Dep Core** (`default-features = false`) | **Precomputed & Parse-First Canary Scanning** (`src/canaries.rs`, `src/verifier.rs`) | Eliminates `O(C * P)` scanning with 4 heap allocations per canary per scan by precomputing `Zeroizing<String>` variants into a safe pure-Rust Aho-Corasick automaton (`O(P + Z)` single pass). Closes JSON `\uXXXX` escape smuggling, multi-pass URL encoding (`%25XX`, bounded 3-pass fixpoint), binary-wrapped / multiline Base64 blobs (up to 64 KiB, whitespace-stripped), and zero-width codepoint interleaving (`\u{200B}`) via an `is_ascii()` fast-path. |
| **Zero-Dep Core** (`default-features = false`) | **Unforgeable `HumanAuditorWitness` ZST** (`src/access.rs`, `src/lib.rs`) | Replaces boolean/ad-hoc authorization checks with a zero-sized (`size_of == 0`), unforgeable capability token (`_sealed: ()`, omitting `Clone`, `Copy`, `Default`, `Serialize`, `Deserialize`) returned by `authorize_human_auditor(...)`. Gates privileged engine controls (`plant_canary_authorized`, `list_canaries_authorized`, `status_summary_authorized`, `verify_draw_proof_authorized`) and unredacted forensic getters. Rejects invisible/control codepoints in `caller_subject` so `"\u{200B}agent_planner"` cannot bypass prefix checks. |
| **Zero-Dep Core** (`default-features = false`) | **`Zeroizing` Secret Custody** (`src/bin/clouseau.rs`, `src/lib.rs`, `src/canaries.rs`, `src/sampler.rs`) | Removes the deprecated `--secret` argv flag (process-list leak), caps `--secret-file` / `--secret-stdin` reads to `MAX_SECRET_BYTES = 4096`, enforces Unix `mode & 0o077 == 0` on secret files, wraps intermediate subkeys and digests in panic-safe `Zeroizing`, zeroizes `PlantedCanary::token_value` on `Drop`, and rejects all-identical-byte low-entropy secrets (e.g., `[0u8; 32]`). |
| **Zero-Dep Core** (`default-features = false`) | **Length-Prefixed Canonical Preimages** (`src/canonical.rs`) | Replaces `|`-delimited and un-delimited string concatenations with a streaming `CanonicalFeed` (`u64` little-endian length prefix + raw bytes) across all **6** cryptographic hash/MAC sites: (1) `ClouseauCaseFileReceipt::compute_hashes` (`V3`, keeping `"1.0"` legacy verification dispatch), (2) `DiagnosticFingerprint::compute` (`V2`), (3) `CanaryTrapVault::mint_and_register` (`V2`, closing cross-tenant `tenant\|location` collisions), (4) `KeyedDrunkenWalkSampler::draw_stumble` (`V2`), (5) `scrub_unicode_triggers_and_probe_date_shift_reversible` (`V2`), and (6) `build_self_healing_plan` (covering all previously omitted plan and action fields). |
| **Zero-Dep Core** (`default-features = false`) | **Verifier, Ledger & Sampler Hardening** (`src/verifier.rs`, `src/ledger.rs`, `src/sampler.rs`) | Adds `max_grant_ttl_cap_secs` (default `3_600` s) to clamp untrusted candidate `max_grant_ttl_secs` values (closing `Some(u64::MAX)` bypasses); extends `subtle::ConstantTimeEq` to all digest comparisons; adds HMAC-authenticated `SamplerCheckpoint` anti-rollback persistence; bounds ledger memory (`max_retained_entries`, `archived_anchor_hash`, `archived_base_sequence_no`) with checked `sequence_no` increments; and makes `clouseau verify-ledger` return `ExitCode::FAILURE` on `TAMPERED`. |
| **Optional: `hardened-unicode`** | **NFKC & UTS #39 Confusable Normalization** (`src/unicode_norm.rs`) | Uses `unicode-normalization` + `unicode-security` behind an `is_ascii()` zero-alloc fast-path (`<5 ns`) to apply `strip_suspicious_codepoints -> NFKC -> UTS #39 skeleton -> lowercase` on `SCRUBBED_PERSUASION_KEYS`, UI banner/source tags, non-ASCII canary scanning (`detected_encoding: "unicode_confusable"`), and `caller_subject`. Blocks homoglyph bypasses (e.g., Cyrillic `rеasoning` or `[LІVE PRODUCTION]`). |
| **Optional: `signed-receipts`** | **Ed25519 Receipt Signing & RFC 9162 Merkle-WORM** (`src/signing.rs`, `src/merkle.rs`) | Adds `ReceiptSigningKey` (zeroized on drop) and `ReceiptVerifyingKey` using `ed25519-dalek` (`verify_strict` against signature malleability) over `INSPECTOR_CLOUSEAU_RECEIPT_SIG_V1 \|\| sha256 \|\| blake3`. Pairs with an RFC 9162 Merkle-WORM accumulator (`0x00` leaf / `0x01` internal domain separation, `O(log N)` frontier) providing `MerkleInclusionProof` and `MerkleConsistencyProof` for `O(log N)` verification instead of `O(N)` linear scans. |
| **Optional: `sealed-reporting`** | **Write-Only Sealed Envelopes & Witness Chain** (`src/envelope.rs`) | Uses `x25519-dalek`, `chacha20poly1305`, `hkdf`, and `rand_core` (`getrandom`) to encrypt `ForensicCasePayload` to an offline `SecurityAdminPublicKey` inside fixed-size padded frames with mandatory witness authentication (see Section 2). |
| **Optional: `full`** | **Convenience Feature Bundle** (`Cargo.toml`) | Enables `["cli", "async-patrol", "hardened-unicode", "signed-receipts", "sealed-reporting"]` in one flag while keeping `default = ["cli", "async-patrol"]` lean for standard users. |

### 1.2 Explicitly Excluded `webmcp-gate` Components (and Rationale)

To preserve `inspector-clouseau`'s architectural boundaries as a lean, zero-inbound, read-only integrity witness, the following `webmcp-gate` subsystems were **explicitly excluded**:

- **No HTTP/gRPC/WebSocket Servers or Inbound Sockets** (`hyper`, `axum`, `tonic`, `reqwest`): Clouseau must never open listening ports or expose control-plane RPCs; adversaries cannot probe or command it over the network.
- **No OAuth2 / OIDC / JWT / mTLS Web Auth Middleware**: Clouseau is not a web gateway; privilege gating is handled locally via the zero-cost `HumanAuditorWitness` ZST and offline asymmetric keys.
- **No Active Mutating Proxy, WAF, or Rate-Limiter Layer**: Violates `"Look, Don't Touch"` (`ClouseauMagnifyingGlass`). Remediation remains strictly decoupled in downstream responders.
- **No HTML/DOM/JS/WASM Parsers** (`html5ever`, `wasmtime`): Unnecessary parser attack surface and binary bloat for structured JSON/text auditing.
- **No Embedded SQL or Key-Value Storage Engines** (`rusqlite`, `rocksdb`, `sled`): WORM ledgers and checkpoints stay portable, auditable, and dependency-light.
- **No Backtracking Regex or ML Inference Runtimes**: Prevents ReDoS and preserves deterministic, zero-LLM-in-the-loop verification.

### 1.3 Key Architectural Trade-Offs

1. **Streaming Pre-Validation vs. `serde_json::Value` Round-Tripping (`i128` Preservation)**
   - *Context*: `ClouseauSpotCheckCandidate` stores high-precision financial/telemetry quantities in `BTreeMap<String, i128>` and `numeric_tolerance: i128`. Standard `serde_json::Value` cannot represent `i128` values outside `i64::MIN..=u64::MAX`.
   - *Decision*: `deserialize_strict_ijson<T>` runs a streaming `DeserializeSeed` pre-validation pass over `&str` (enforcing byte limit, depth `<= 32`, duplicate-key rejection, total key count, and no trailing tokens) and then deserializes directly from `&str` into `T` without intermediate `serde_json::Value` conversion.
   - *Trade-Off*: Pays a second lightweight parse pass on validated inputs (`~15–40 µs` for `10 KiB`) in exchange for lossless `i128` fidelity and zero duplicate-key smuggling.

2. **`Drop` Implementation on `PlantedCanary` (Memory Zeroization vs. Pattern Destructuring)**
   - *Context*: `PlantedCanary` holds `token_value` and `planted_location` as public fields.
   - *Decision*: Implement `Drop` on `PlantedCanary` to zeroize `token_value` on drop, alongside a custom `fmt::Debug` that redacts `token_value` and `planted_location`.
   - *Trade-Off*: In Rust, types implementing `Drop` cannot be moved out of via struct pattern destructuring (`let PlantedCanary { token_value, .. } = canary;`). This is accepted as an intentional `0.2.0` minor breaking change to guarantee secrets do not linger in freed heap memory or leak into debug logs.

3. **Ed25519 + X25519 Sharing `curve25519-dalek` (and Dual `sha2`/`digest` Lockfile Note)**
   - *Context*: `signed-receipts` uses `ed25519-dalek 2.1` and `sealed-reporting` uses `x25519-dalek`.
   - *Decision*: Keep both behind opt-in Cargo features while aligning on the Curve25519 ecosystem so enabling both features shares `curve25519-dalek` rather than pulling two distinct elliptic-curve implementations.
   - *Trade-Off*: `ed25519-dalek 2.1` currently pins an older `sha2`/`digest` major line than the crate's `sha2 0.11`, causing dual `sha2`/`digest` versions in `Cargo.lock` and a `~150–220 KB` binary delta when `signed-receipts` is enabled. Isolating this behind an opt-in feature keeps default builds completely unaffected.

4. **Zero-Width Stripping in Zero-Dep Core vs. Full NFKC / UTS #39 Behind `hardened-unicode`**
   - *Context*: Full Unicode normalization and confusable tables add `~280–450 KB` to release binaries.
   - *Decision*: Strip suspicious zero-width/invisible codepoints (`is_suspicious_unicode_backdoor_trigger_codepoint`) inside zero-dep core canary scanning (guarded by an `is_ascii()` fast-path), while gating full UAX #15 NFKC and UTS #39 confusable skeletons behind `hardened-unicode`.
   - *Trade-Off*: Core builds stay tiny (`+~8 KB`) yet still block `\u{200B}`-interleaved canary smuggling out of the box; homoglyph defense is one feature flag away.

5. **Constant Patrol Exit Code vs. Fail-Closed Offline Verification**
   - *Context*: Parent processes and orchestrators observe CLI exit status.
   - *Decision*: In stealth/sealed patrol mode, inspection commands return a constant `ExitCode::SUCCESS` across both `NothingToSeeHere` and `BrassWhistleAndon` verdicts so a compromised parent wrapper cannot infer detections from exit codes. Conversely, offline `clouseau verify-ledger` returns `ExitCode::FAILURE` when a ledger is `TAMPERED`.

6. **`#[non_exhaustive]` on `ClouseauError`**
   - *Decision*: Mark `ClouseauError` as `#[non_exhaustive]` in `0.2.0` so future security invariants can introduce specific error variants without forcing semver-breaking changes on downstream callers.

---

## 2. Interception-Resistant Reporting Threat Model & Architecture

### 2.1 Interception Threat Audit (Closed Channels)

Prior to `v0.2.0`, an adversary with read access to shared logs, observability pipelines (OpenTelemetry, Grafana, webhooks), stdout, or local process state could intercept Clouseau's reporting and turn the auditor's own telemetry into an attack oracle:

- **Log-Level & Event-Name Side-Channels (`tracing`)**: Splitting `info!` (`clouseau_stumble_clean`) vs. `warn!` (`clouseau_discrepancy_detected`) and logging `canary_id`, `tenant_scope`, `kind`, `surface`, `verdict`, and `tick_no - sequence_no` exposed canary deployment timing, active verdicts, empty-pool ticks, and blind spots.
- **VRF Patrol Window Leakage (`ClouseauCaseFileReceipt`)**: Exposing `next_stumble_delay_ms` directly revealed the next patrol window (up to `60.6` minutes of unmonitored time). Crucially, `src/sampler.rs` derives `next_stumble_delay_ms = 1_500 + (u64::from_be_bytes(tag[16..24]) % 46_001)` directly from `vrf_proof_hex`—meaning scrubbing `next_stumble_delay_ms` alone was insufficient if `vrf_proof_hex` remained in operational telemetry.
- **Forensic & Remediation Oracle Leakage**: Plaintext `discrepancies` and `SelfHealingPlan.actions[].action_summary` exposed `planted_location`, `canary_id`, `detected_encoding`, `ground_truth`, `allowed_tolerance`, `expected_sha256` (enabling real-digest replay), `max_ttl_secs`, and `actual_source`. Returning `Option<SelfHealingPlan>` (`None` on clean) created a presence side-channel.
- **Plaintext Scrub Receipts, Debug Dumps & CLI `argv`**: `TriggerScrubAndDateShiftCanaryReceipt` stored plaintext `original_prompt` and `scrubbed_prompt`; `PlantedCanary` derived `Debug` exposing raw `token_value`; CLI `--payload`/`--prompt` exposed sensitive inputs via `argv`; and alert-only webhooks allowed trivial selective dropping of `S0` alerts.

### 2.2 Four-Layer Defense Architecture

```mermaid
flowchart TD
    Engine["InspectorClouseauEngine (Read-Only, Zero-Inbound)"]
    Engine --> L1Ops["Layer 1: OperationalTelemetryView (Zero-Dep Core)<br/>No verdict, surface, VRF proof, delay, or canary location"]
    Engine --> L1For["Layer 1: ForensicCasePayload (SecurityAdmin-Only)<br/>Gated by HumanAuditorWitness"]

    L1Ops --> OTel["Shared Ops Plane / Logs<br/>TelemetryRedactionPolicy::Stealth (Uniform info! heartbeats)"]

    L1For --> L4["Layer 4: Priority-Sorted 4 KiB Padded Frame<br/>S0 > S1 > S2 truncation + CSPRNG padding (4,192 B wire)<br/>1 frame per VRF tick (incl. ChaffHeartbeat)"]
    L4 --> L2["Layer 2: Write-Only Sealed Envelope (sealed-reporting)<br/>Ephemeral X25519 + HKDF-SHA256 + ChaCha20-Poly1305<br/>Encrypted to offline SecurityAdminPublicKey"]
    L2 --> L3["Layer 3: Witness Auth & Hash Chain<br/>envelope_seq_no + prev_envelope_hash_sha256<br/>Mandatory Ed25519 sig or HMAC-SHA256 witness_auth_mac"]

    L3 --> Witness["External clouseau-witness (No Decryption Key)<br/>Verifies chain, auth MAC/sig, transit delay & dead-man's-switch liveness"]
    L3 --> Admin["Offline SecurityAdmin / HSM (SecurityAdminUnsealKey)<br/>Decrypts ForensicCasePayload via clouseau unseal"]
```

#### Layer 1 — Split-Tier Reporting & `TelemetryRedactionPolicy` (Zero-Dep Core, `src/reporting.rs`)

- **Split-Tier Types**:
  - `OperationalTelemetryView`: Safe for shared observability pipelines. Contains only `schema_version`, `sequence_no`, `case_id`, `inspected_at_utc`, optional HMAC-pseudonymized `target_pseudonym_hmac` / `tenant_pseudonym_hmac` (keyed by a domain-separated `telemetry_pseudonym_key`), `forensic_payload_blake3`, and receipt hashes. Explicitly omits `verdict`, `surface`, `discrepancies`, `vrf_proof_hex`, `next_stumble_delay_ms`, and `planted_location`.
  - `ForensicCasePayload`: Full case evidence, accessible only via `&HumanAuditorWitness` or inside a Layer 2 sealed envelope.
  - **Compile-Time Sink Boundary**: Future observability sinks (e.g., `otel-sink`) accept `&OperationalTelemetryView` exclusively and never take a raw `ClouseauCaseFileReceipt`.
- **`TelemetryRedactionPolicy`**:
  - `Stealth` *(production default)*: Emits a single uniform `info!` event (`clouseau_patrol_heartbeat`) with identical field keys for clean inspections and `BrassWhistleAndon` breaches; emits `clouseau_vault_updated` without `kind` or `tenant_scope`.
  - `RedactedOperational`: Emits pseudonymized operational correlation metadata while redacting all forensic details, VRF proofs, delays, and canary locations.
  - `#[cfg(debug_assertions)] DebugLocalOnly`: Compiled out of release builds; permitted only for local development diagnostics.
- **Redacted Plans, Scrub Reports & CLI Hygiene**:
  - `build_redacted_self_healing_plan` emits opaque `containment_handle` and `runbook_id` identifiers without interpolating `planted_location`, `expected_sha256`, or thresholds into `action_summary`.
  - `TriggerScrubAndDateShiftCanaryReceipt::to_redacted_report()` replaces plaintext prompts with `original_prompt_blake3` and `scrubbed_prompt_blake3`.
  - CLI adds `--payload-file`, `--prompt-file`, and `--redacted` to avoid `argv` and stdout leakage.

#### Layer 2 — Write-Only Asymmetric Sealed Envelopes (`feature = "sealed-reporting"`, `src/envelope.rs`)

- **Write-Only Custody**: Clouseau is provisioned with **only** `SecurityAdminPublicKey { key_id: [u8; 8], bytes: [u8; 32] }`. The corresponding `SecurityAdminUnsealKey(Zeroizing<[u8; 32]>)` never touches the monitored host—it resides exclusively offline (`clouseau unseal`) or in an HSM. Even full post-facto host compromise cannot decrypt past or in-flight envelopes.
- **Cryptographic Construction** (pure-Rust, `#![forbid(unsafe_code)]`):
  1. **Startup & Per-Seal Key Validation**: `SecurityAdminPublicKey` rejects all-zero and small-order Curve25519 points via `subtle`. `key_id` is deterministically derived as `BLAKE3("INSPECTOR_CLOUSEAU_ADMIN_PK_ID_V1" || admin_pk)[..8]` (never caller-supplied).
  2. **Ephemeral ECDH**: Generate a fresh per-envelope ephemeral X25519 keypair `(eph_sk, eph_pk)` (zeroized on drop) and assert `shared_secret.was_contributory()` on every seal.
  3. **Key Derivation**: Derive a one-time AEAD key and nonce via `HKDF-SHA256` with `salt = "INSPECTOR_CLOUSEAU_SEALED_ENVELOPE_V1"` and `info` binding `key_id || eph_pk || admin_pk || envelope_seq_no || version`.
  4. **AEAD Encryption**: Encrypt the padded payload with `ChaCha20-Poly1305`, authenticating the cleartext `SealedEnvelopeHeader` as AEAD Associated Data (AAD).

#### Layer 3 — Mandatory Witness Auth, Anti-Suppression & Dead-Man's-Switch Liveness

- **Hash-Chained Envelope Stream**: Every emitted frame header carries a monotonic `envelope_seq_no` and `prev_envelope_hash_sha256` chaining over the previous frame's header and ciphertext.
- **Mandatory Sender Authentication (Forged-Chaff Substitution Defense)**:
  - *Threat*: If `sealed-reporting` were used without sender authentication, a network/host interceptor knowing `admin_pk` could drop a `BrassWhistleAndon` frame and forge a valid `ChaffHeartbeat` with matching `envelope_seq_no` and `prev_envelope_hash_sha256`.
  - *Mitigation*: `SealedEnvelopeHeader` requires mandatory sender authentication on every frame: an Ed25519 `sender_sig_ed25519` when `signed-receipts` is enabled, or a zero-dep HMAC-SHA256 `witness_auth_mac` keyed by a domain-separated `witness_auth_key` shared strictly between Clouseau and `clouseau-witness`.
- **Separation of Duties (`clouseau-witness`)**:
  - `EnvelopeChainVerifier` paired with `WitnessLivenessContract { max_silence_ms, max_transit_delay_ms }` enables an external `clouseau-witness` service to verify sequence continuity, hash-chain integrity, sender authentication, transit latency, and dead-man's-switch liveness **without** holding `SecurityAdminUnsealKey`.
  - Any `SequenceGap`, `ChainBroken`, `ReplayDetected`, `SilenceDeadlineExceeded`, or `TransitDelayExceeded` triggers an out-of-band `S0` tamper alarm while Clouseau remains strictly zero-inbound.

#### Layer 4 — Traffic-Analysis Resistance & Priority-Sorted 4 KiB Padded Frames

- **Constant-Size Wire Frames**: `SealedFrameSize` defaults to a `4096 B` plaintext body (`[u32_be len][payload][CSPRNG padding]`), yielding a fixed `4,192 B` wire frame. `ChaffHeartbeat`, `NothingToSeeHere`, and `BrassWhistleAndon` frames are bit-length identical on the wire and IND-CPA indistinguishable.
- **Priority-Sorted Truncation (`S0 > S1 > S2`)**:
  - *Threat*: An adversary could intentionally generate voluminous low-severity (`S2`) noise to push a critical `S0` canary leak past the `4096 B` frame cutoff.
  - *Mitigation*: Before serializing `ForensicCasePayload` into the fixed-size frame, discrepancies are deterministically priority-sorted—`S0` (canary leaks) `>` `S1` (taint, banner spoofing, citation digest tampering) `>` `S2` (numeric drift, orphaned grants, salami-slicing)—and any dropped low-priority tail items are counted in `truncated_discrepancy_count: u32`.
- **Constant-Cadence Emission & Decoupled Remediation**:
  - `spawn_sealed_low_volume_patrol` emits exactly one sealed frame on every VRF tick (emitting a `ChaffHeartbeat` on empty candidate pools), eliminating alert-only bursts.
  - Synchronous `SelfHealingResponder` execution is decoupled from sealed-frame emission so remediation work cannot introduce a tick-latency side channel between `ChaffHeartbeat`, clean, and breach ticks.

---

## 3. Performance & Binary-Size Budget

All measurements reflect release builds (`opt-level = 3`, `#![forbid(unsafe_code)]`) on standard 64-bit server CPUs.

| Feature / Component | Operation / Workload | Latency / Memory Budget | Release Binary Delta | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Zero-Dep Core** (`default-features = false`) | Strict I-JSON pre-validation + parse (`10 KiB`) | `~15–40 µs` | Included in core (`+~8 KB` total) | Preserves `i128` via streaming pre-validation |
| **Zero-Dep Core** (`default-features = false`) | Precomputed Aho-Corasick canary scan (`100` canaries / `16 KiB`) | `~35–80 µs` (**20–50x faster** than `0.1.x`'s `~1.5–4 ms`) | Included in core | `O(P + Z)` single pass; `is_ascii()` fast-path for ZWSP strip |
| **Zero-Dep Core** (`default-features = false`) | `HumanAuditorWitness` ZST gate | `0 ns` / `0 B` | `0 B` | Compile-time zero-sized capability token |
| **Zero-Dep Core** (`default-features = false`) | Streaming `CanonicalFeed` hashing | Saves `~2–5 µs` / receipt | Included in core | Eliminates intermediate `format!` heap allocation |
| **Zero-Dep Core** (`default-features = false`) | Split-tier `OperationalTelemetryView` redaction | `+1–3 µs` / stumble (`~512 B` view) | Included in core | `+0` external dependencies |
| **`hardened-unicode`** | ASCII fast-path normalization | `<5 ns` (`0` heap allocs) | `+~280–450 KB` | Unicode NFKC + UTS #39 confusable tables |
| **`hardened-unicode`** | Non-ASCII normalization (`4 KiB`) | `~40–120 µs` | (same) | Applied to keys, banners, canaries, subjects |
| **`signed-receipts`** | Ed25519 sign / `verify_strict` | `~25–45 µs` sign / `~60–90 µs` verify | `+~150–220 KB` | Includes dual `sha2`/`digest` lockfile versions with `ed25519-dalek 2.1` |
| **`signed-receipts`** | RFC 9162 Merkle append / proof verify (`N = 1,000,000`) | `~1–3 µs` append / `~5–10 µs` verify | (same) | Replaces `~2–4 s` `O(N)` linear scan |
| **`sealed-reporting`** | Seal 4 KiB frame (`X25519` + `HKDF` + `ChaCha20-Poly1305` + pad) | `~55–90 µs` / envelope; `~8 KiB` transient zeroized RAM; `4,192 B` / tick wire | `+~90–140 KB` | Shares `curve25519-dalek` with `signed-receipts` when both are enabled |
| **`full` bundle** | All optional features enabled | Sum of enabled paths above | `+~500–750 KB` over default | Default feature set (`cli`, `async-patrol`) remains unchanged |

---

## 4. Upgrade & Migration Notes (`0.1.0` -> `0.2.0`)

`v0.2.0` is a minor pre-1.0 release with targeted security-driven breaking changes. Standard library consumers using `default-features = false` or default features (`["cli", "async-patrol"]`) pull **zero** new external crates unless they opt into `hardened-unicode`, `signed-receipts`, `sealed-reporting`, or `full`.

### 4.1 Breaking Changes & Action Items

1. **CLI `--secret` Flag Removed**:
   - *Change*: Passing the master secret via `--secret <VALUE>` on the command line is removed to eliminate `/proc/<pid>/cmdline` and shell-history exposure.
   - *Migration*: Provide secrets via `CLOUSEAU_MASTER_SECRET` (default), `--secret-env <VAR>`, `--secret-file <PATH>`, or `--secret-stdin`. Secret files and stdin inputs are capped at `4096 B`; on Unix, `--secret-file` must have permissions `0600` or `0400` (`mode & 0o077 == 0`).

2. **Low-Entropy Master Secrets Rejected**:
   - *Change*: `from_master_secret` and `from_secret_bytes` now reject all-identical-byte secrets (such as `[0u8; 32]` or repeated ASCII characters).
   - *Migration*: Replace placeholder test/dev secrets like `"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"` with high-entropy 32+ byte keys.

3. **`PlantedCanary` Implements `Drop` and Redacted `Debug`**:
   - *Change*: `PlantedCanary` zeroizes `token_value` on `Drop` and redacts `token_value` and `planted_location` in `fmt::Debug`.
   - *Migration*: Replace any struct destructuring (`let PlantedCanary { token_value, .. } = canary;`) with field borrows (`&canary.token_value`). Do not rely on `Debug` output containing raw canary tokens in tests or logs.

4. **`ClouseauError` Is `#[non_exhaustive]`**:
   - *Change*: `ClouseauError` is marked `#[non_exhaustive]` and adds variants including `StrictJsonViolation` and `InvalidSignature`.
   - *Migration*: Add a catch-all `_ => ...` arm to exhaustive `match` expressions over `ClouseauError`.

5. **Privileged Controls Gated by `HumanAuditorWitness`**:
   - *Change*: Obtain a zero-sized `HumanAuditorWitness` via `authorize_human_auditor(role, subject, is_machine_or_delegated, has_tenant_scope)` to invoke `plant_canary_authorized`, `list_canaries_authorized`, `status_summary_authorized`, `verify_draw_proof_authorized`, and unredacted forensic getters. `caller_subject` now rejects invisible/control Unicode codepoints. `verify_human_auditor` is deprecated.

6. **Canonical Preimage Domain Tag Bump (`V2` / `V3`) & Ledger Compatibility**:
   - *Change*: Newly minted canaries, VRF proofs, diagnostic fingerprints, trigger scrub receipts, self-healing plans, and `2.0` receipts use length-prefixed `CanonicalFeed` preimages.
   - *Backward Compatibility*: `ClouseauCaseFileReceipt::verify_integrity()` dispatches on `schema_version` and retains `"1.0"` verification support so historical `0.1.x` WORM ledgers remain verifiable without re-hashing.

7. **Capped `max_grant_ttl_secs` Policy**:
   - *Change*: `ReasoningBlindedLiteralVerifier::max_grant_ttl_cap_secs` defaults to `3_600` seconds and clamps candidate-supplied `max_grant_ttl_secs`.
   - *Migration*: If legitimate workloads require longer dormant grant TTLs, configure `verifier.max_grant_ttl_cap_secs` explicitly on the engine rather than relying on candidate payloads.

8. **CLI Exit Codes & Stealth Mode**:
   - *Change*: `clouseau verify-ledger` now exits with `ExitCode::FAILURE` when ledger integrity is `TAMPERED`. Conversely, `stumble` in stealth/sealed reporting mode exits with constant `ExitCode::SUCCESS` across clean and breach verdicts to prevent parent-process verdict inference.
   - *Migration*: Update CI/automation scripts calling `verify-ledger` to check exit status directly, and consume sealed envelopes or `OperationalTelemetryView` rather than CLI exit codes for patrol alerting.

9. **Opting Into New Hardening Features**:
   - Add only the features required by your threat model in `Cargo.toml`:
     ```toml
     # Tier A + homoglyph defense + signed Merkle-WORM receipts
     inspector-clouseau = { version = "0.2", default-features = false, features = ["hardened-unicode", "signed-receipts"] }

     # Tier B/C interception-resistant sealed reporting + async patrol
     inspector-clouseau = { version = "0.2", features = ["signed-receipts", "sealed-reporting"] }
     ```
