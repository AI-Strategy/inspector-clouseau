# Inspector Clouseau MCP Server (`clouseau-mcp`)

`clouseau-mcp` is an isolated, opt-in workspace companion crate (`crates/clouseau-mcp`) that exposes **Inspector Clouseau** as a strictly read-only **Model Context Protocol (MCP)** server over `stdio` so external applications—such as Claude Desktop, Cursor, Antigravity, VS Code, or custom orchestrators—can invoke Clouseau's spot-auditing and verification tools directly.

## Architectural Decisions & Trade-Offs

### 1. Separate Workspace Crate vs. Root Feature
- **Decision**: Implemented as a dedicated workspace member (`crates/clouseau-mcp`, mirroring `crates/clouseau-decisions`) rather than a feature inside the core `inspector-clouseau` crate.
- **Rationale**: Keeps the core `inspector-clouseau` library zero-dependency-expansion and cleanly separates MCP wire-protocol concerns from the deterministic auditing engine.
- **Zero New Supply-Chain Dependencies**: `clouseau-mcp` implements JSON-RPC 2.0 / MCP framing directly on top of `serde`, `serde_json`, `clap`, and `inspector-clouseau`'s strict I-JSON parser, adding zero new third-party crates to `Cargo.lock`.

### 2. Stdio-Only Transport (Zero Inbound Network Sockets)
- **Decision**: Communicates exclusively over newline-delimited JSON-RPC 2.0 on `stdin`/`stdout` (negotiating MCP protocol revisions `2025-06-18`, `2025-03-26`, and `2024-11-05`).
- **Rationale**: Preserves `SECURITY.md`'s **Zero Inbound Network / API Surface** invariant. No TCP/HTTP listening sockets are opened, eliminating network-level attack surfaces while remaining natively compatible with standard MCP clients.
- **Memory & Framing Hardening**: Every inbound frame is bounded to `MAX_JSON_INPUT_BYTES` (4 MiB) before UTF-8 decoding and validated through `inspector_clouseau::deserialize_strict_ijson` to reject duplicate-key smuggling and excessive nesting depth.

### 3. Interception-Safe Redacted Defaults & Privileged Tool Gating
- **Threat Model Alignment**: An AI agent calling MCP tools is a **Tier A** untrusted caller.
- **Redacted by Default**: `clouseau_stumble`, `clouseau_canary_scan`, and `clouseau_scrub_triggers` default to `redacted: true` (`OperationalTelemetryView`, `RedactedTriggerScrubReport`, and location-free canary hit counts). Passing `redacted: false` is rejected unless the operator explicitly starts `clouseau-mcp` with `--allow-unredacted`.
- **Gated `clouseau_canary_mint`**: Because minting a canary returns the raw decoy token value, `clouseau_canary_mint` is hidden from `tools/list` and rejected by `tools/call` unless the operator explicitly passes `--allow-canary-mint` (intended strictly for trusted orchestrator apps, never untrusted AI agents).
- **Offline-Only `unseal`**: `EnvelopeUnsealer` (`clouseau unseal`) is permanently excluded from MCP to preserve the offline `SecurityAdminUnsealKey` boundary.
- **Out-of-Band Secret Custody**: Master secrets and witness HMAC keys are never accepted via MCP tool arguments or CLI `argv`; they are loaded exclusively from `CLOUSEAU_MASTER_SECRET`, `--secret-env <VAR>`, `--secret-file <PATH>` (`0400`/`0600` on Unix, max `4096 B`), or `--witness-auth-key-file <PATH>`, held in `zeroize::Zeroizing` buffers, and redacted in `Debug`.

---

## Available MCP Tools

| Tool Name | Master Secret Required? | Default Posture | Purpose |
| :--- | :---: | :--- | :--- |
| `clouseau_status` | No | Public-safe attestation | Returns `ClouseauMagnifyingGlass` read-only witness, enabled features, and security posture (never exposes secrets or VRF state). |
| `clouseau_scrub_triggers` | No | `redacted: true` | Scrubs invisible/bidi/PUA/tag Unicode backdoor triggers and checks `+/-365d` counterfactual date-shift sleeper divergence. |
| `clouseau_canary_scan` | Yes | `redacted: true` | Scans an outbound payload for literal, case-folded, URL-, hex-, zero-width-, or Base64-encoded canary leaks. Never returns raw canary values. |
| `clouseau_stumble` | Yes | `redacted: true` | Runs an HMAC-SHA256 VRF spot-stumble over `ClouseauSpotCheckCandidate`s; supports optional write-only `seal_to_pubkey` (`sealed-reporting`). |
| `clouseau_verify_ledger` | No | Read-only verification | Verifies SHA-256 + BLAKE3 hash-chain continuity of exported `ClouseauCaseFileReceipt` arrays. |
| `clouseau_witness_verify` | Optional | Zero-decryption-key witness | Verifies `SealedForensicEnvelope` chain continuity, sender auth (Ed25519 `verifying_key_hex` or server HMAC key), and liveness (`sealed-reporting`). |
| `clouseau_drill` | No | Air-gapped chaos drill | Runs synthetic "Cato Surprise Attack" drills (`full_suite` or individual scenarios). |
| `clouseau_canary_mint` | Yes | **Disabled by default** | Mints a deterministic decoy canary honeytoken. Only exposed when started with `--allow-canary-mint`. |

---

## Building & Running

```bash
# Build the MCP server binary (default features: hardened-unicode, signed-receipts, sealed-reporting)
cargo build --release -p clouseau-mcp

# Run with default interception-safe posture (reads CLOUSEAU_MASTER_SECRET if set)
export CLOUSEAU_MASTER_SECRET="replace-with-32-byte-high-entropy-secret"
./target/release/clouseau-mcp

# Run with a restricted secret file and trusted orchestrator options
./target/release/clouseau-mcp \
  --secret-file ./secrets/clouseau.key \
  --allow-canary-mint \
  --allow-unredacted
```

## MCP Client Configuration Example

Add `clouseau-mcp` to your MCP client configuration (Claude Desktop, Cursor, Antigravity, VS Code, etc.):

```json
{
  "mcpServers": {
    "inspector-clouseau": {
      "command": "/path/to/clouseau-mcp",
      "args": [],
      "env": {
        "CLOUSEAU_MASTER_SECRET": "replace-with-32-byte-high-entropy-secret"
      }
    }
  }
}
```

> **Tip**: If you only need stateless verification tools (`clouseau_status`, `clouseau_scrub_triggers`, `clouseau_verify_ledger`, `clouseau_witness_verify` with Ed25519 pubkey, `clouseau_drill`), you can omit `CLOUSEAU_MASTER_SECRET` altogether.
