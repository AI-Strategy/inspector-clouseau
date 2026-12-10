# Inspector Clouseau Security Test & Red-Team Matrix

This matrix maps `inspector-clouseau` and `clouseau-decisions` threat classes, cryptographic invariants, and formal Lean 4 kernel properties to executable Rust tests and CI gates (following the numbered red-team regression discipline established in `webmcp-gate`).

## Coverage Policy & Tiers

| Tier | Scope | Target Line Floor | Target Region Floor |
| :--- | :--- | :---: | :---: |
| **Tier 1: Cryptographic & Security Kernel** | `access.rs`, `unicode_norm.rs`, `canaries.rs`, `envelope.rs`, `signing.rs`, `merkle.rs`, `json_strict.rs`, `canonical.rs`, `ledger.rs`, `clouseau-decisions/src/{sanitize,bridge}.rs` | ≥ 95% | ≥ 92% |
| **Tier 2: Audit Engine & Protocol** | `lib.rs`, `patrol.rs`, `verifier.rs`, `responder.rs`, `sampler.rs`, `reporting.rs`, `drill.rs`, `incident.rs`, `clouseau-decisions/src/{probe,protocol,client}.rs` | ≥ 90% | ≥ 87% |
| **Tier 3: CLI Entrypoint** | `src/bin/clouseau.rs` | ≥ 85% | ≥ 80% |
| **Workspace CI Gate** | All `src/` and `crates/*/src/` | ≥ 88% enforced in CI (currently **89.35%**, ratcheting to 92%) | — |

## Numbered Red-Team Regression Matrix (`RT-01`–`RT-12`)

| ID | Threat / Security Invariant | Primary Verification Tests | Formal Kernel Backing |
| :--- | :--- | :--- | :--- |
| **RT-01** | Length-prefixed canonical preimage collision resistance (`Some("")` vs `None`, domain separation, constant-time digest comparison) | `tests/tier1_hardening.rs::rt01_canonical_feed_domain_separation_and_ct_digest_comparison`, `tests/security_invariants.rs::test_length_prefixed_preimages_prevent_delimiter_collisions` | — |
| **RT-02** | RFC 7493 Strict I-JSON parser-differential defense (duplicate keys, depth/key/byte caps, trailing tokens, `i128` losslessness, multibyte UTF-8 truncation) | `tests/tier1_hardening.rs::rt02_strict_ijson_resource_caps_trailing_tokens_and_escaped_extraction`, `tests/property_fuzz.rs::fuzz_strict_ijson_*` | `ClouseauKernel.Numeric` |
| **RT-03** | Ed25519 strict verification, weak-seed rejection, and cross-domain signature replay isolation (receipt vs envelope vs Merkle STH) | `tests/tier1_hardening.rs::rt03_ed25519_key_validation_and_cross_domain_signature_isolation`, `tests/security_invariants.rs::test_ed25519_receipt_signing_and_rfc9162_merkle_proofs` | `ClouseauKernel.Ledger` |
| **RT-04** | RFC 9162 Merkle-WORM `O(log N)` inclusion & append-only consistency proofs (empty, boundary, out-of-bounds, mutated nodes) | `tests/tier1_hardening.rs::rt04_merkle_worm_tree_boundary_and_error_paths`, `tests/property_fuzz.rs::fuzz_merkle_worm_tree_inclusion_and_consistency_proofs` | `ClouseauKernel.Merkle` |
| **RT-05** | Write-only X25519 + ChaCha20-Poly1305 sealed envelope confidentiality, small-order key rejection, constant-size indistinguishability, and `Debug` secret redaction | `tests/tier1_hardening.rs::rt05_sealed_envelope_key_parsing_debug_redaction_and_wrong_recipient`, `tests/property_fuzz.rs::fuzz_sealed_envelope_*`, `tests/security_invariants.rs::test_small_order_x25519_public_key_rejected` | `ClouseauKernel.Access` |
| **RT-06** | Canary honeytoken parse-first egress defense (zero-width Unicode, JSON `\uXXXX`, nested percent-encoding, Base64, rotation grace window, `Debug` redaction) | `tests/tier1_hardening.rs::rt06_canary_vault_rotation_scan_cap_and_debug_redaction`, `tests/property_fuzz.rs::fuzz_canary_scan_*` | `ClouseauKernel.Verdict` |
| **RT-07** | Role-gated forensic detail vs interception-safe redacted self-healing plans (zero leakage of canary location or thresholds) | `tests/tier1_hardening.rs::rt07_authorized_vs_redacted_self_healing_plan_isolation`, `tests/security_invariants.rs::test_redacted_self_healing_plan_hides_canary_location_and_thresholds` | `ClouseauKernel.Access` |
| **RT-08** | Witness-chain drop, sequence gap, forged chaff, ciphertext tamper, and silence-deadline violation detection without decryption keys | `tests/cli_integration.rs::sealed_cli_tests::witness_verify_*`, `tests/property_fuzz.rs::fuzz_envelope_chain_verifier_multi_frame_healthy` | `ClouseauKernel.Ledger` |
| **RT-09** | CLI secret-custody & DoS boundary (removed argv `--secret`, 4 KiB secret cap, bounded JSON file cap, stdin conflict rejection) | `tests/cli_integration.rs::cli_boundary_payload_file_stdin_redacted_drill_and_oversized_secret_errors`, `tests/cli_integration.rs::removed_cli_secret_argv_flag_is_rejected` | — |
| **RT-10** | `clouseau-decisions` local canary-before-egress blocking, persuasion scrubbing, and loopback HTTP transport error/JSON fault handling | `crates/clouseau-decisions/tests/decisions_integration.rs::http_client_loopback_transport_*`, `canary_*`, `persuasive_prose_is_scrubbed_*` | `ClouseauKernel.DecisionsBridge` |
| **RT-11** | Strict one-way advisory escalation (`effective_verdict >= literal_verdict`, monotonic drift bps, fail-safe degradation without swallowing canary blocks) | `crates/clouseau-decisions/tests/decisions_integration.rs::strict_one_way_escalation_*`, `lean4_conformance_decisions_bridge_vectors_match_rust` | `ClouseauKernel.DecisionsBridge` |
| **RT-12** | Lean 4 Verified Security Kernel ↔ Rust differential conformance (`ClouseauKernel.Numeric`, `Verdict`, `DecisionsBridge`) | `crates/clouseau-decisions/tests/lean_conformance.rs`, `proofs/ClouseauKernel/Conformance.lean` | `ClouseauKernel.*` |

## Rationale & Architectural Notes

- **Offline-Only Execution**: HTTP transport tests in `clouseau-decisions` bind strictly to `127.0.0.1:0` (`TcpListener`) and never touch external networks, ensuring deterministic CI runs and zero secret egress.
- **Zero-`sorry` Formal Parity**: CI builds `proofs/`, verifies zero `sorry`/`admit`, regenerates `conformance_vectors.json` via `lake exe clouseau-conformance`, and confirms zero drift against the committed vector file consumed by Rust's conformance tests.
- **Feature-Flag Matrix**: Every optional security feature (`hardened-unicode`, `signed-receipts`, `sealed-reporting`, `http-client`) is compiled and tested independently in CI so feature-gated security checks never silently regress.
