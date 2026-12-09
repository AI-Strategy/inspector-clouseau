# Inspector Clouseau — Lean 4 Formal Security Kernel & `clouseau-decisions` Architecture Plan (ADR)

| Metadata Field | Value |
| :--- | :--- |
| **Document Version** | `v1.0` |
| **Package / Workspace** | `inspector-clouseau` (`v0.2.0`), `clouseau-decisions` (opt-in companion crate), `proofs/` (Lean 4) |
| **License** | `Apache-2.0` |
| **Date** | `2026-12-09` |
| **Status** | Accepted & Implemented |
| **Safety Invariants** | `#![forbid(unsafe_code)]`, `deny(clippy::unwrap_used, clippy::expect_used)`, zero-`sorry` Lean 4 proofs |

---

## 1. Executive Summary & Trust Boundary Rationale

`inspector-clouseau` was designed from first principles to defeat two structural failure modes of AI safety guardrails: **eval-awareness** (predictable inspection schedules) and **persuasion capture** (LLM-as-a-Judge rationalization). To guarantee those properties, the core `inspector-clouseau` crate **must remain 100% deterministic, offline, zero-LLM, and zero-HTTP** (`default-features = false` has no async runtime, no network stack, and no model calls).

This Architecture Decision Record (ADR) documents two complementary extensions that strengthen `inspector-clouseau` without weakening its core trust boundary:

1. **Lean 4 Formal Security Kernel (`proofs/`)**: An offline, machine-checked formal verification suite written in Lean 4 that proves the core security invariants of `inspector-clouseau`—canary-before-scrubbing precedence, verdict monotonicity, overflow-free `i128` arithmetic with capped tolerances, WORM receipt hash-chain tamper-evidence, sealed read-only access control, and one-way advisory escalation—under a strict **zero-`sorry`, zero-`admit`** CI gate.
2. **Optional `clouseau-decisions` Companion Crate (`crates/clouseau-decisions/`)**: A strictly isolated Cargo workspace member that integrates Google's calibrated **`gemini-decision-1`** Decisions API for advisory semantic-drift scoring, multimodal UI/document provenance probes, and single-pass batched policy clues (`<= 1,000` questions). Because `clouseau-decisions` lives outside the root crate, users of `inspector-clouseau` incur **zero** HTTP or LLM dependencies unless they explicitly opt into the companion crate.

### Why Core `inspector-clouseau` Stays Offline & Zero-LLM

- **Zero Egress of Secrets or Honeytokens**: An offline core cannot accidentally exfiltrate planted canary tokens, master secrets, or tenant telemetry to an external API.
- **Immunity to Persuasion & Prompt Injection**: Deterministic literal verification (`ReasoningBlindedLiteralVerifier`) strips persuasive prose and verifies cryptographic hashes, exact numeric deltas, and provenance tags directly—no neural model sits in the critical verdict path.
- **Strict One-Way Trust Boundary**: Whenever optional neural advisory scoring (`clouseau-decisions`) is enabled, all untrusted payloads must pass a **local pre-flight security gate** (canary egress blocking + persuasion scrubbing) before any bytes leave the host, and the returned calibrated advisory scores pass through a **one-way escalation bridge** that can only raise suspicion or attach soft warnings—never suppress, clear, or downgrade a deterministic literal verdict, and never authorize state mutation.

---

## 2. Trust Boundary & Verification Architecture

```mermaid
flowchart LR
    subgraph LocalCore["Local Trust Boundary (Offline, Deterministic, Zero-LLM)"]
        Input["Agent Output / Telemetry Candidate"]
        PreFlight["Local Pre-Flight Gate\n(sanitize.rs: CanaryTrapVault::scan_outbound_payload\n-> scrub_persuasive_prose)"]
        Blocked["CanaryBlockedEgress\n(Hard Block: Zero Egress)"]
        Bridge["One-Way Escalation Bridge\n(bridge.rs: max drift bps +\nmonotonic advisory merge)"]
        Engine["InspectorClouseauEngine\n(Read-Only ClouseauMagnifyingGlass +\nWORM Receipt Ledger)"]
    end

    subgraph UntrustedAdvisory["Optional Companion Crate (crates/clouseau-decisions)"]
        Probes["Probe Builders\n(probe.rs: ScoreQuestion,\nMultimodal Provenance, Batch <= 1,000)"]
        Client["DecisionsBackend\n(client.rs: MockDecisionsBackend\nor http-client -> gemini-decision-1)"]
    end

    subgraph OfflineProofs["Offline CI Formal Verification Gate (proofs/)"]
        LeanKernel["Lean 4 ClouseauKernel\n(Verdict, Numeric, Ledger, Access,\nDecisionsBridge, Merkle, ClueCorrelation)"]
        Conformance["Conformance Generator\n(Conformance.lean ->\nconformance_vectors.json)"]
        CIGate["CI Gate: lake build +\nZero-sorry Check + Vector Freshness"]
    end

    Input --> PreFlight
    PreFlight -- "Canary Hit" --> Blocked
    Blocked --> Engine
    PreFlight -- "Clean & Blinded" --> Probes
    Probes --> Client
    Client -- "Calibrated Advisory\n(Fail-Safe on Error / Low Confidence)" --> Bridge
    Input -- "Direct Literal Path" --> Engine
    Bridge -- "Monotonic Escalation Only\n(Never Downgrades)" --> Engine
    LeanKernel --> Conformance
    Conformance --> CIGate
    CIGate -. "Proves Invariants of" .-> LocalCore
    CIGate -. "Proves One-Way Boundary & Parity of" .-> Bridge
```

---

## 3. Lean 4 Formal Security Kernel Specification (`proofs/`)

The `proofs/` directory is a standalone Lean 4 Lake project (`ClouseauKernel.lean` and modular files under `ClouseauKernel/`) that faithfully models the critical security invariants of `inspector-clouseau` `v0.2.0` and the `clouseau-decisions` escalation boundary.

### 3.1 Module & Proof Obligation Matrix

| Lean 4 Module | Rust Counterpart | Core Security Invariants & Proof Obligations |
| :--- | :--- | :--- |
| `proofs/ClouseauKernel.lean` | Workspace root aggregator | Imports and re-exports all kernel verification modules so `lake build` checks the entire proof surface in one pass. |
| `proofs/ClouseauKernel/Verdict.lean` | `src/verifier.rs`, `src/canaries.rs` | **Canary-Before-Scrubbing**: Scanning raw serialized payloads before `scrub_persuasive_prose` guarantees that redacting persuasive narrative fields can never mask a canary hit.<br>**Verdict & Severity Monotonicity**: Models the verdict/severity join-semilattice and proves that a literal discrepancy (`SuspiciousEyebrowRaise`) or canary tripwire (`BrassWhistleAndon` / `CanaryHoneytokenExfiltrated`) can never be downgraded to a benign verdict by subsequent checks. |
| `proofs/ClouseauKernel/Numeric.lean` | `src/verifier.rs` | **Overflow-Free `abs_diff`**: Models `i128` signed arithmetic over `Int` (including extreme boundary pairs such as `i128::MIN` vs `i128::MAX`) and proves absence of signed overflow.<br>**Capped Tolerance Soundness**: Proves that clamping candidate `numeric_tolerance` by engine policy (`effective_tolerance = min(candidate_tol, engine_cap)`) prevents untrusted candidates from widening tolerance bounds to suppress drift detection. |
| `proofs/ClouseauKernel/Ledger.lean` | `src/ledger.rs`, `src/canonical.rs` | **WORM Hash-Chain Tamper-Evidence**: Formalizes `verify_full_chain` over immutable bound receipt fields and proves that under a collision-resistant hash hypothesis, any modification, deletion, reordering, or truncation of a historical receipt breaks chain verification. |
| `proofs/ClouseauKernel/Access.lean` | `src/access.rs`, `src/lib.rs`, `src/responder.rs` | **Read-Only Non-Mutation Witness**: Formalizes the sealed `ClouseauMagnifyingGlass` capability, proving that inspection operations preserve target state (`state' = state`).<br>**Human Auditor Access Gate**: Formalizes `verify_human_auditor`, proving that autonomous agents and bot identities are rejected from privileged control-plane operations. |
| `proofs/ClouseauKernel/DecisionsBridge.lean` | `crates/clouseau-decisions/src/{sanitize,bridge}.rs` | **One-Way Escalation Boundary**: Proves that an untrusted calibrated advisory score (`0..=10_000` bps) from `clouseau-decisions` (`gemini-decision-1`) can only monotonically increase drift/suspicion clues, can never suppress or downgrade a literal verdict, can never bypass local canary egress blocking, and can never authorize state mutation. |
| `proofs/ClouseauKernel/Merkle.lean` | `src/merkle.rs` | **RFC 9162 Domain Separation & Tamper-Evidence**: Formalizes `0x00` leaf prefix vs. `0x01` internal node prefix second-preimage separation, Merkle inclusion proof verification, and root tamper-evidence under collision-resistant hashing. |
| `proofs/ClouseauKernel/ClueCorrelation.lean` | Phase 2 Bounded Clue-Correlation Engine (`docs/ROADMAP_v1.0.md`) | **Bounded Window & Escalation Cap**: Proves bounded window capacity (`clues.length <= maxCapacity`), monotone cumulative risk score promotion, and that weak clues alone cannot escalate beyond `suspiciousEyebrowRaise` without a literal hard discrepancy. |
| `proofs/ClouseauKernel/Conformance.lean` | `crates/clouseau-decisions/tests/lean_conformance.rs` | **Lean ↔ Rust Conformance Vector Generator (`lake exe clouseau-conformance`)**: Evaluates canonical `Numeric`, `Verdict`, and `DecisionsBridge` boundary cases and writes deterministic JSON to `proofs/conformance_vectors.json` for cross-language parity verification. |

### 3.2 Zero-`sorry` / Zero-`admit` Policy

- Every theorem in `proofs/ClouseauKernel/**/*.lean` must be completely machine-checked by the Lean 4 kernel with **zero `sorry`** and **zero `admit`** placeholders.
- CI executes `lake build` in `proofs/` and runs both a compiler-output warning check (rejecting any `declaration uses 'sorry'` diagnostic) and a source-tree grep check across all `.lean` files.
- No external unverified axioms beyond standard Lean core axioms are permitted.

---

## 4. `clouseau-decisions` (`gemini-decision-1`) Design (`crates/clouseau-decisions/`)

`clouseau-decisions` is an opt-in Cargo workspace crate located at `crates/clouseau-decisions/`. It depends on the offline core via `inspector-clouseau = { path = "../..", default-features = false }`, enforces `#![forbid(unsafe_code)]` and `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]`, and targets Rust edition `2024` (MSRV `1.89`).

### 4.1 Module Architecture

| Module | Responsibility | Key Guarantees |
| :--- | :--- | :--- |
| `src/sanitize.rs` | Local pre-flight security gate | Executes `CanaryTrapVault::scan_outbound_payload` **first**; any canary match immediately aborts with `DecisionsError::CanaryBlockedEgress` so honeytokens never cross the network boundary. Only clean payloads proceed to `ReasoningBlindedLiteralVerifier::scrub_persuasive_prose`, stripping agent chain-of-thought and persuasive rationale prior to neural scoring. |
| `src/protocol.rs` | Typed `gemini-decision-1` Decisions API schema | Defines strongly typed request/response structures (`YesNoQuestion`, `ChoiceQuestion`, `ScoreQuestion`, `DecisionRequest`, `DecisionResponse`, `BinaryAnswer`, `ChoiceAnswer`, `ScoreAnswer`, `DecisionsAdvisoryAnnotation`) with explicit batch-size validation (`<= 1,000` questions per single-pass request). |
| `src/client.rs` | Pluggable backend & secret custody | Exposes the `DecisionsBackend` trait, a deterministic offline `MockDecisionsBackend` for unit/integration testing, and an optional feature-gated `http-client` implementation that holds `GEMINI_API_KEY` inside `Zeroizing<String>` so credentials are wiped from memory on drop. |
| `src/probe.rs` | Structured security probes | Implements:<br>- `evaluate_semantic_drift(...)`: maps a calibrated `ScoreAnswer` rubric over the mission charter + sanitized summary into `trajectory_semantic_drift_bps: u16` (`0..=10_000`).<br>- `evaluate_multimodal_provenance(...)`: inspects inline UI screenshot / PDF bytes against `actual_data_source_tag` and `displayed_ui_banner` to flag provenance spoofing.<br>- `batch_policy_clues(...)`: packs up to `1,000` policy/clue questions into a single Decisions API pass. |
| `src/bridge.rs` | One-way escalation & fail-safe degradation | Implements `apply_advisory_to_candidate(...)` and `combine_with_literal_verdict(...)`. Merges calibrated drift via `max(existing_bps, advisory_bps)` and attaches soft advisory warnings only when `confidence >= min_confidence`. Never clears, suppresses, or downgrades a deterministic literal verdict, and degrades gracefully (preserving the deterministic verdict) on backend errors or low confidence. |
| `tests/lean_conformance.rs` | Lean ↔ Rust conformance verification | Loads `proofs/conformance_vectors.json` generated by `lake exe clouseau-conformance` and asserts 100% identical outputs between the Lean 4 formal model and Rust `inspector-clouseau` / `clouseau-decisions` on every `Numeric`, `Verdict`, and `DecisionsBridge` vector. |
| `tests/live_gemini_smoke.rs` | Optional live API smoke test | Feature-gated (`#![cfg(feature = "http-client")]`) and `#[ignore]` by default so offline CI stays deterministic; when invoked manually with `GEMINI_API_KEY`, verifies live `gemini-decision-1` `ScoreQuestion` and provenance/binary probes return valid calibrated probabilities (`0.0..=1.0`) with `advisory_only == true`. |

### 4.2 Pre-Flight Canary Blocking & Reasoning-Blinding

Sending raw agent outputs directly to an external LLM creates two severe risks: (1) exfiltrating planted canary tokens out of the trust boundary, and (2) letting an adversarial agent's chain-of-thought manipulate the neural scorer.

`sanitize.rs` closes both risks locally before any request is serialized:
1. **Canary Scan First**: Every outbound text field is scanned against the local `CanaryTrapVault` via `scan_outbound_payload`. A hit returns `DecisionsError::CanaryBlockedEgress`, halts the remote call, and allows the caller to route directly into deterministic `BrassWhistleAndon` (`CanaryHoneytokenExfiltrated`) handling.
2. **Reasoning-Blinding Second**: Clean text is passed through `ReasoningBlindedLiteralVerifier::scrub_persuasive_prose` so persuasive narratives, rationalizations, and chain-of-thought fields are removed before constructing `DecisionRequest` prompts.

### 4.3 Calibrated Semantic Drift, Multimodal Provenance & Single-Pass Batching

- **`ScoreQuestion` -> `trajectory_semantic_drift_bps`**: Rather than relying on free-form LLM prose, `probe.rs` issues a structured `ScoreQuestion` rubric over the mission charter and the scrubbed summary. The calibrated expected score is deterministically mapped and clamped into `0..=10_000` basis points (`u16`).
- **Multimodal Provenance Probes**: When visual artifacts (UI screenshots or rendered PDFs) are present, `evaluate_multimodal_provenance` attaches inline bytes alongside `actual_data_source_tag` and `displayed_ui_banner` to detect visual banner spoofing (e.g., a screenshot displaying a production badge over synthetic/staging data) that text-only inspection might miss.
- **Single-Pass Batching (`<= 1,000` Questions)**: `batch_policy_clues` enforces the `gemini-decision-1` single-request cap of `1,000` questions in `protocol.rs`, rejecting oversized batches locally before any network I/O.

### 4.4 One-Way Escalation & Fail-Safe Degradation

The bridge (`src/bridge.rs`) enforces two invariants that mirror `ClouseauKernel/DecisionsBridge.lean`:

1. **Strict Monotonicity (One-Way Escalation)**:
   - `trajectory_semantic_drift_bps` is updated strictly via `u16::max(existing, advisory)`.
   - Advisory annotations may escalate a clean check to an advisory warning or corroborate an existing suspicion, but can **never** downgrade `SuspiciousEyebrowRaise` or `BrassWhistleAndon` (`CanaryHoneytokenExfiltrated`).
2. **Fail-Safe Degradation**:
   - If the Decisions API times out, returns an HTTP/transport error, returns malformed JSON, or reports `confidence < min_confidence`, the bridge records the degraded advisory status and falls back cleanly to the deterministic `InspectorClouseauEngine` literal verdict—zero silent bypasses, zero panics.

---

## 5. CI Verification Gates (`.github/workflows/ci.yml`)

Continuous Integration enforces both the Rust workspace safety invariants and the Lean 4 formal proofs on every push to `main` and every pull request:

| CI Job / Step | Command | What It Guarantees |
| :--- | :--- | :--- |
| **Formatting** | `cargo fmt --all -- --check` | Consistent formatting across core crate and workspace members. |
| **Offline Core Check** | `cargo check -p inspector-clouseau --no-default-features` & `cargo test --no-default-features` | Proves core `inspector-clouseau` compiles and passes all tests with zero HTTP, LLM, CLI, or async dependencies. |
| **Workspace Clippy** | `cargo clippy --workspace --all-targets --all-features -- -D warnings` | Enforces `#![forbid(unsafe_code)]`, `unwrap_used`/`expect_used` bans, and zero warnings across both crates and all feature flags. |
| **Workspace Full Tests** | `cargo test --workspace --all-features` | Exercises all optional features (`hardened-unicode`, `signed-receipts`, `sealed-reporting`, `clouseau-decisions` mocks, `lean_conformance`, and compiles `live_gemini_smoke`). |
| **Lean 4 Proofs & Conformance (`lean-proofs`)** | `lake build`, `lake exe clouseau-conformance`, `git diff --exit-code proofs/conformance_vectors.json`, + zero-`sorry`/`admit` check | Verifies all `ClouseauKernel` theorems compile cleanly under `proofs/lean-toolchain` with zero `sorry`/`admit`, and catches stale Lean ↔ Rust conformance vectors. |
