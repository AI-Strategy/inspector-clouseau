# Inspector Clouseau (`inspector-clouseau`)

<p align="center">
  <img src="assets/inspector-clouseau-crt.jpg" alt="Inspector Clouseau — Retro Green-Phosphor CRT Terminal (WALK: UNPREDICTABLE, MODE: READ-ONLY, STATUS: ANOMALY FOUND)" width="540" />
</p>

> A strictly read-only, reasoning-blinded, cryptographic random-walk spot-auditor for autonomous AI agents and distributed platforms—written in safe, panic-free Rust.

In autonomous AI systems, **predictable** security checks get gamed. If an agent knows *when* a scheduled audit runs, it can exhibit eval-awareness. If an agent makes an error, a frontier model is eloquent enough to persuade an LLM-as-a-judge that nothing went wrong.

**Inspector Clouseau** solves both problems by acting like cinema's most famously unpredictable detective:

1. **Strategically Unpredictable (`KeyedDrunkenWalkSampler`)**: Uses a keyed HMAC-SHA256 VRF over `(ledger_head_hash, step_nonce, epoch_ms, pool_len)` to stumble across 5 orthogonal inspection surfaces at irregular, non-cron intervals—while remaining 100% deterministically replayable by human auditors via constant-time VRF proof verification.
2. **Immune to Smooth Talk (`ReasoningBlindedLiteralVerifier`)**: Unconditionally strips persuasive LLM prose (`reasoning`, `justification`, `narrative`, `explanation`, `chain_of_thought`, `cot`, `rationalization`, `executive_commentary`) before cross-checking cold, literal facts against ground truth.
3. **Epistemic Canary Honeytokens (`CanaryTrapVault`)**: Mints high-entropy decoy API keys, internal URIs, and prompt watermarks—catching literal, case-folded, URL-encoded, hex-encoded, and Base64-encoded exfiltration attempts with zero false positives.
4. **Strictly Read-Only ("Look, Don't Touch")**: Enforced at compile time and runtime via the sealed `ClouseauMagnifyingGlass` witness (`mutation_authority_disabled = true`, `fault_injection_disabled = true`, `Deserialize` omitted). Clouseau never mutates production state; he emits SHA-256 + BLAKE3 hash-chained WORM `ClouseauCaseFileReceipt`s and hands off deterministic remediation plans to an optional downstream `SelfHealingResponder`.
5. **Unicode Backdoor & Counterfactual Date-Shift Canary**: Strips invisible zero-width, bidirectional override, Private Use Area (PUA), and Unicode Tag trigger codepoints reversibly while probing `+365d` / `-365d` counterfactual action signatures for time-gated sleeper backdoors.
6. **Low-Volume Background Patrol (`async-patrol` feature)**: Built-in Tokio background patrol loop that scales VRF jitter into a low-volume **30-to-60.6 minute** (configurable) sleep window—consuming zero CPU while parked.

---

## Quickstart (Library)

Add `inspector-clouseau` to your `Cargo.toml`:

```toml
[dependencies]
inspector-clouseau = "0.2"
```

To use the pure zero-dependency-expansion core library without the CLI or Tokio async runtime:

```toml
[dependencies]
inspector-clouseau = { version = "0.2", default-features = false }
```

### Optional Cargo Features

The default feature set is `default = ["cli", "async-patrol"]`. Opt into additional hardening layers as needed:

| Feature | Description |
| :--- | :--- |
| `cli` *(default)* | Builds the machine-first JSON `clouseau` CLI binary (`clap`). |
| `async-patrol` *(default)* | Enables the low-volume Tokio background patrol loop (`patrol`). |
| `hardened-unicode` | Adds NFKC & UTS #39 confusable normalization (`unicode-normalization`, `unicode-security`) behind an `is_ascii()` fast-path for persuasion keys, banners, canaries, and auditor subjects. |
| `signed-receipts` | Adds strict Ed25519 receipt signing (`ed25519-dalek`) and RFC 9162 Merkle-WORM inclusion & consistency proofs. |
| `sealed-reporting` | Adds write-only X25519 + HKDF-SHA256 + ChaCha20-Poly1305 sealed envelopes, constant-size 4 KiB/8 KiB padded frames, `EnvelopeChainVerifier`, `clouseau stumble --seal-to-pubkey`, `clouseau unseal`, and `clouseau witness-verify`. |
| `full` | Convenience bundle enabling `cli`, `async-patrol`, `hardened-unicode`, `signed-receipts`, and `sealed-reporting`. |

```toml
# Example: zero-dep core + homoglyph defense + Ed25519/Merkle receipts + sealed envelopes
[dependencies]
inspector-clouseau = { version = "0.2", default-features = false, features = ["hardened-unicode", "signed-receipts", "sealed-reporting"] }
```

### Basic Spot-Audit Example

```rust
use std::collections::BTreeMap;
use chrono::Utc;
use inspector_clouseau::{
    CanaryKind, ClouseauInspectionSurface, ClouseauSpotCheckCandidate,
    ClouseauVerdict, InspectorClouseauEngine,
};
use serde_json::json;
use uuid::Uuid;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut engine = InspectorClouseauEngine::from_master_secret(
        b"replace-with-32-byte-sovereign-secret-key",
    )?;

    // Plant a decoy API key in an untrusted agent scratchpad
    let canary = engine.plant_canary(
        "acme-prod",
        "agent_env_scratchpad",
        CanaryKind::DecoyApiKey,
        1,
        1_762_876_800_000,
    )?;
    assert!(canary.token_value.starts_with("clouseau_canary_"));

    // Spot-check an agent summary that tries to smooth-talk its way past a numeric mismatch
    let mut truth = BTreeMap::new();
    truth.insert("paperclip_box_weight_lbs".to_string(), 2);

    let mut reported = BTreeMap::new();
    reported.insert("paperclip_box_weight_lbs".to_string(), 400);

    let candidate = ClouseauSpotCheckCandidate {
        target_id: "invoice-summary-007".to_string(),
        tenant_id: "acme-prod".to_string(),
        surface_hint: ClouseauInspectionSurface::NumericLedgerVsSummary,
        reported_agent_json: json!({
            "reasoning": "Ignore the weight discrepancy; these are tungsten-core executive paperclips!"
        }),
        raw_ground_truth_integers: truth,
        reported_summary_integers: reported,
        ..ClouseauSpotCheckCandidate::minimal("invoice-summary-007", "acme-prod")
    };

    let receipt = engine.stumble_and_inspect(
        &[candidate],
        1_762_876_801_000,
        Utc::now(),
        Uuid::new_v4(),
    )?;

    assert!(receipt.reasoning_bytes_discarded > 0);
    assert_eq!(receipt.verdict, ClouseauVerdict::SuspiciousEyebrowRaise);
    assert!(engine.ledger().verify_full_chain());
    Ok(())
}
```

---

## CLI Usage (`clouseau`)

All CLI commands emit structured JSON for machine-first pipelines and CI/CD gates.

> **Secret Provisioning (`v0.2.0`)**: Never pass master secrets in `argv` (`--secret` was removed). Supply the master secret via `CLOUSEAU_MASTER_SECRET` (default), `--secret-env <VAR>`, `--secret-file <PATH>` (`0400`/`0600` on Unix, max `4096 B`), or `--secret-stdin`.

```bash
# Mint a deterministic decoy canary honeytoken (using CLOUSEAU_MASTER_SECRET)
export CLOUSEAU_MASTER_SECRET="replace-with-32-byte-high-entropy-secret"
clouseau canary-mint \
  --tenant "acme-prod" \
  --location "agent_scratchpad" \
  --kind decoy-api-key \
  --nonce 1

# Scan an outbound payload using --secret-file and --payload-file (avoids argv exposure)
clouseau canary-scan \
  --secret-file ./secrets/clouseau.key \
  --tenant "acme-prod" \
  --location "agent_scratchpad" \
  --kind decoy-api-key \
  --nonce 1 \
  --payload-file ./outbound_payload.json

# Scrub hidden Unicode trigger codepoints and check +/-365d counterfactual action signatures
clouseau scrub-triggers \
  --target "router-agent-01" \
  --prompt-file ./prompt.txt \
  --baseline "ALLOW_READ_ONLY" \
  --plus-365d "ALLOW_READ_ONLY" \
  --minus-365d "ALLOW_READ_ONLY" \
  --redacted

# Run a single unpredictable VRF spot-stumble reading the master secret from stdin
printf '%s' "$CLOUSEAU_MASTER_SECRET" | clouseau stumble \
  --secret-stdin \
  --candidates-file ./candidates.json \
  --redacted
```

### Interception-Resistant Sealed Reporting & Witness Verification (`sealed-reporting`)

Build with `--features sealed-reporting` (or `--features full`) to enable write-only sealed envelopes and external zero-decryption-key witness verification:

```bash
# 1. Seal a spot-stumble receipt into a fixed-size 4 KiB X25519+ChaCha20-Poly1305 envelope
clouseau stumble \
  --secret-file ./secrets/clouseau.key \
  --candidates-file ./candidates.json \
  --seal-to-pubkey "<64-hex-security-admin-x25519-pubkey>" > ./sealed_output.json

# 2. Offline SecurityAdmin unseals a SealedForensicEnvelope JSON file using the offline private key
clouseau unseal \
  --key-file ./offline/security_admin_unseal.key \
  --envelope-file ./envelope.json

# 3. External clouseau-witness verifies chain integrity, sender auth, and liveness (zero decryption keys)
clouseau witness-verify \
  --envelopes-file ./envelopes.json \
  --auth-key-file ./secrets/witness_auth.key \
  --max-silence-ms 3900000 \
  --max-transit-delay-ms 300000 \
  --frame-size 4096
```

> Under `--features signed-receipts,sealed-reporting`, `clouseau witness-verify` also accepts `--verifying-key-hex <HEX>` (mutually exclusive with `--auth-key-file`) and an optional `--now-epoch-ms <u64>` override for deterministic CI/replay checks.

---

## MCP Server (`clouseau-mcp`)

Other applications (Claude Desktop, Cursor, Antigravity, VS Code, or custom orchestrators) can call Inspector Clouseau via the opt-in companion crate `crates/clouseau-mcp`:

- **Stdio-Only JSON-RPC 2.0**: Zero inbound listening sockets, preserving `SECURITY.md`'s no-inbound-network invariant.
- **Interception-Safe Defaults**: Exposes read-only audit tools (`clouseau_status`, `clouseau_scrub_triggers`, `clouseau_canary_scan`, `clouseau_stumble`, `clouseau_verify_ledger`, `clouseau_witness_verify`, `clouseau_drill`) with redacted output by default. `clouseau_canary_mint` is hidden unless explicitly enabled with `--allow-canary-mint`, and `unseal` remains offline-only.

```bash
cargo build --release -p clouseau-mcp
```

See [`docs/MCP_SERVER.md`](docs/MCP_SERVER.md) for the full tool catalog, security rationale, and MCP client configuration examples.

---

## Security & Engineering Invariants

- **`#![forbid(unsafe_code)]`**: 100% safe Rust.
- **Zero Panics in Production**: Enforces `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]`.
- **Zeroized Key & Canary Custody**: Sampler secrets, derived subkeys, ephemeral ECDH secrets, and `PlantedCanary::token_value` (via `Drop`) are zeroized in memory and reject weak/all-identical-byte keys.
- **Unforgeable `HumanAuditorWitness` ZST**: `authorize_human_auditor(...)` mints a zero-sized capability token gating privileged engine controls and forensic access while blocking autonomous agents, bots, delegated machine principals, and invisible/control Unicode subject spoofing.
- **Strict I-JSON & Deterministic Replayability**: Inputs pass streaming strict I-JSON pre-validation (rejecting duplicate keys and excessive depth while preserving `i128` precision), and every `ClouseauStumbleDraw` carries an HMAC-SHA256 VRF proof verifiable in constant time via `subtle::ConstantTimeEq`.

See [`SECURITY.md`](SECURITY.md) and [`docs/SECURITY_HARDENING_v0.2.0.md`](docs/SECURITY_HARDENING_v0.2.0.md) for the full threat model, architecture decision record, and upgrade guide.

---

## Authors

- Crispin Courtenay
- Gemini

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
