# Security Policy

## Architectural Positioning: Independent System, Shared Incident Plane

`inspector-clouseau` operates as an **independent, out-of-band integrity witness** that emits signed, tamper-evident evidence into a shared canonical log and incident plane:

- **Not Core Security**: Inspector Clouseau does not replace IAM, WAFs, SIEMs, runtime sandboxes, or primary security controls. It is an orthogonal chaos-auditing witness designed to catch subtle drift, sleeper triggers, persuasion attacks, and canary exfiltration that primary controls miss.
- **Zero Shared Fate & Zero Shared Credentials**: Clouseau maintains its own master secret, VRF state, and execution lifecycle, completely decoupled from core security infrastructure and agent credentials. A compromise of an AI agent or primary service credential must not grant control over Clouseau's sampling schedule or canary vault.
- **Zero Inbound Network / API Surface**: Clouseau exposes no inbound listening sockets, control-plane RPCs, or HTTP endpoints. Adversaries cannot query its schedule, disable patrols, or inject commands over the network.
- **Strictly Read-Only Pull + Interception-Resistant Reporting**: Clouseau pulls target state strictly read-only and emits tamper-evident, hash-chained WORM receipts (`ClouseauCaseFileReceipt`) or write-only encrypted envelopes (`SealedForensicEnvelope`). Downstream remediation (`responder`) consumes receipts independently.

## Threat Model & Trust Boundaries (Tier A vs. Tier B/C)

| Threat Tier | Adversary Capabilities | Defense Posture & Deployment Mode |
| :--- | :--- | :--- |
| **Tier A** *(Compromised AI Agent / Prompt Injection)* | Persuasive prose, sycophancy, citation laundering, duplicate-key JSON smuggling, homoglyph/zero-width evasion, salami-slicing numeric drift, invisible Unicode / date-shift sleeper triggers, honeytoken smuggling inside reasoning fields. | **Zero-dep core + `hardened-unicode` (`v0.2.0`)**: Defended by strict I-JSON pre-validation, `ReasoningBlindedLiteralVerifier`, precomputed Aho-Corasick canary-before-scrubbing scanning, NFKC/UTS #39 confusable normalization, HMAC-SHA256 VRF unpredictability, `ClouseauMagnifyingGlass` read-only witness, and length-prefixed WORM receipt hashing. |
| **Tier B / C** *(Host-Level Compromise / Shared Pipeline Interceptor / Malicious Insider)* | Reading shared observability pipelines (OTel/logs/stdout), inferring patrol windows from telemetry, dropping or forging outbound alert frames, scraping process RAM for decryption keys, tampering with local logs, or killing the Clouseau process. | **Interception-resistant reporting (`sealed-reporting` + `signed-receipts`, `v0.2.0`)**: Split-tier `OperationalTelemetryView` + `TelemetryRedactionPolicy::Stealth`, write-only X25519 + ChaCha20-Poly1305 sealed envelopes (offline `SecurityAdminUnsealKey`), constant-size 4 KiB CSPRNG-padded frames with `ChaffHeartbeat` cadence, and an external `clouseau witness-verify` / `EnvelopeChainVerifier` dead-man's switch holding zero decryption keys. |

> **Important**: Running `inspector-clouseau` as an in-process library defends against **Tier A** threats only. If your threat model includes **Tier B/C** adversaries with host or root access, isolate Clouseau out-of-process with independent credentials, enable `sealed-reporting` + `signed-receipts`, and verify egress liveness externally via `EnvelopeChainVerifier` / `clouseau witness-verify` (see [`docs/SECURITY_HARDENING_v0.2.0.md`](docs/SECURITY_HARDENING_v0.2.0.md) and [`docs/ROADMAP_v1.0.md`](docs/ROADMAP_v1.0.md)).

## Core Invariants

1. **Read-Only Witness (`ClouseauMagnifyingGlass`)**: The auditing engine never mutates target databases, feature flags, or production state. `ClouseauMagnifyingGlass` omits `Deserialize` so external callers cannot forge capability flags.
2. **Unforgeable `HumanAuditorWitness` Capability Token**: Privileged engine controls (`plant_canary_authorized`, `list_canaries_authorized`, `status_summary_authorized`, `verify_draw_proof_authorized`) and unredacted forensic access (`forensic_payload_authorized`) require a zero-sized (`size_of == 0`), non-`Clone`, non-`Copy`, non-`Serialize`, non-`Deserialize` `HumanAuditorWitness` minted exclusively by `authorize_human_auditor(...)`. Autonomous agents, bots, delegated machine principals, and subjects containing invisible/control Unicode codepoints are unconditionally rejected.
3. **Separation of Detection & Remediation**: Downstream self-healing or containment (`responder`) is strictly decoupled from detection (`InspectorClouseauEngine`) and never introduces synchronous tick-latency side channels in sealed patrol mode.
4. **No Unsafe Code & Panic-Free Production**: `#![forbid(unsafe_code)]` and `deny(clippy::unwrap_used, clippy::expect_used)` are enforced crate-wide.
5. **Constant-Time Verification**: All VRF proof, digest, and MAC comparisons use `subtle::ConstantTimeEq`.

## Interception-Resistant Reporting & Write-Only Sealed Envelope Guarantees

When operating with shared observability pipelines or untrusted transport hops, `v0.2.0` enforces a four-layer reporting architecture:

1. **Split-Tier Telemetry & Stealth Logging (Zero-Dep Core)**:
   - `OperationalTelemetryView` exposes only correlation IDs, HMAC-pseudonymized target/tenant tokens, and integrity hashes—explicitly omitting `verdict`, `surface`, `discrepancies`, `vrf_proof_hex`, `next_stumble_delay_ms`, and `planted_location`.
   - `TelemetryRedactionPolicy::Stealth` (production default) emits uniform `info!` heartbeats (`clouseau_patrol_heartbeat`) with identical field keys for both clean ticks and `BrassWhistleAndon` detections.
   - `build_redacted_self_healing_plan` and `TriggerScrubAndDateShiftCanaryReceipt::to_redacted_report()` prevent remediation summaries and scrub receipts from leaking canary locations, expected digests, thresholds, or plaintext prompts.
2. **Write-Only Asymmetric Sealed Envelopes (`sealed-reporting`)**:
   - The monitored host holds **only** `SecurityAdminPublicKey` (validated against all-zero and small-order Curve25519 points, with `key_id` deterministically derived via `BLAKE3`).
   - `SecurityAdminUnsealKey` (`Zeroizing<[u8; 32]>`) resides strictly offline (`clouseau unseal`) or inside an HSM. Even complete post-facto compromise of the monitored host cannot decrypt past or in-flight `SealedForensicEnvelope` frames.
   - Every envelope uses a fresh ephemeral X25519 keypair (asserting `was_contributory()`), `HKDF-SHA256` key derivation binding header metadata, and `ChaCha20-Poly1305` AEAD with the cleartext `SealedEnvelopeHeader` authenticated as AAD.
3. **Mandatory Witness Auth & Dead-Man's-Switch Liveness (`EnvelopeChainVerifier`)**:
   - Every envelope carries a monotonic `envelope_seq_no`, `prev_envelope_hash_sha256`, and mandatory sender authentication (Ed25519 `sender_sig_ed25519` under `signed-receipts`, or HMAC-SHA256 `witness_auth_mac` keyed by a domain-separated `WitnessAuthKey`). This prevents interceptors knowing `SecurityAdminPublicKey` from dropping breach frames and substituting forged `ChaffHeartbeat` frames.
   - An external verifier (`EnvelopeChainVerifier` / `clouseau witness-verify`) verifies chain continuity, sender authentication, transit delay, and silence deadlines (`WitnessLivenessContract`) while holding **zero decryption keys**.
4. **Constant-Size Padded Frames & Priority-Sorted Truncation**:
   - All payloads (`ChaffHeartbeat`, `NothingToSeeHere`, `BrassWhistleAndon`) are serialized into fixed-size CSPRNG-padded frames (`4096 B` default body -> `4,192 B` wire frame, or `8192 B` body), eliminating length-based traffic analysis.
   - Discrepancies are deterministically sorted `S0 > S1 > S2` prior to frame serialization so low-severity `S2` noise cannot truncate critical `S0` canary leaks.

## Secret Custody & CLI Provisioning Invariants

- **No `argv` Secrets**: The legacy `--secret` CLI flag was **removed** in `v0.2.0` to eliminate `/proc/<pid>/cmdline`, `ps`, and shell-history leakage.
- **Hardened Secret Channels**: Provide master secrets via:
  - **Environment variable (default)**: `CLOUSEAU_MASTER_SECRET` (or `--secret-env <VAR>`).
  - **Secret file**: `--secret-file <PATH>` (capped at `4096 B`; Unix permissions strictly enforced to `mode & 0o077 == 0`, i.e., `0400` or `0600`).
  - **Standard input**: `--secret-stdin` (capped at `4096 B`, never touches disk or `argv`).
- **Sensitive Input Hygiene**: Prefer `--payload-file` / `--payload-stdin` (for `canary-scan`) and `--prompt-file` / `--prompt-stdin` (for `scrub-triggers`) over inline flags to keep sensitive payloads out of `argv`.
- **Memory Zeroization & Entropy Enforcement**: Resolved secrets, derived subkeys, ephemeral ECDH secrets, signing keys, and unseal keys are held in `zeroize::Zeroizing` buffers and wiped on drop. `PlantedCanary` implements `Drop` to zeroize `token_value` and redacts `token_value` and `planted_location` in `fmt::Debug`. All-identical-byte low-entropy secrets (e.g., `[0u8; 32]`) are rejected at initialization.

## Reporting a Vulnerability

Please do not open public GitHub issues for security vulnerabilities. Report suspected vulnerabilities privately to the repository maintainers with:

- A minimal reproduction or failing test case
- Impact assessment (e.g., canary bypass, VRF predictability, WORM hash-chain collision, envelope/witness bypass, or persuasion-scrubbing bypass)
- Suggested remediation if available
