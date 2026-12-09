# Dependency Update, Security Audit & Verification Log (2026-12-09)

- **Repository:** `inspector-clouseau` (`v0.1.0`)
- **Date:** 2026-12-09
- **Toolchain:** `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)`
- **MSRV Change:** `rust-version = "1.85"` → `rust-version = "1.89"`

---

## 1. Architectural Rationale & Trade-offs

1. **Security Remediation (`serde_json >= 1.0.157`)**
   - `cargo audit` identified two active vulnerabilities in `serde_json 1.0.156`:
     - `RUSTSEC-2026-0649`: Deserializing `RawValue` from `Map` skips JSON validation.
     - `RUSTSEC-2026-0650`: Parsing `Value` from untrusted input can overflow stack.
   - **Decision:** Set the lower bound in `Cargo.toml` explicitly to `serde_json = "1.0.157"` (rather than `"1.0"`) so downstream library consumers cannot accidentally resolve vulnerable `<= 1.0.156` versions.

2. **MSRV Bump (`1.85` → `1.89`) & RustCrypto Modernization**
   - `sha2 0.11.3` (MSRV `1.88`) and `uuid 1.29.3` (MSRV `1.89`) were held back by `rust-version = "1.85"`.
   - **Decision:** Bump `rust-version` to `1.89` (well behind the current stable `1.100.1` used locally and in CI). Upgrading to `hmac 0.13.0` + `sha2 0.11.3` migrates the cryptographic stack to `digest 0.11.3` and `hybrid-array 0.4.16`, removing legacy `generic-array 0.14.7`, `cpufeatures 0.2.17`, and `version_check 0.9.5`.
   - **Code Adaptation:** `hmac 0.13` requires `hmac::KeyInit` to be imported explicitly for `HmacSha256::new_from_slice`; updated imports in `src/canaries.rs` and `src/sampler.rs`.

3. **Retention of `chrono 0.4.45` (`RUSTSEC-2026-0543` Unmaintained Advisory)**
   - `cargo audit` emits an informational warning that `chrono` is marked unmaintained (`RUSTSEC-2026-0543`, 2026-09-14).
   - **Decision:** Keep `chrono 0.4.45` (latest release) for this maintenance pass because `chrono::DateTime<Utc>` is exposed across the public API (`ledger`, `verifier`, CLI, and examples). Migrating to `jiff` or `time` is a breaking public API change and should be tracked as a dedicated decision.

---

## 2. Dependency Inventory & Changes

### Direct Dependencies (`Cargo.toml` / `Cargo.lock`)

| Crate | Previous Spec / Lock | Updated Spec / Lock | Status |
|---|---|---|---|
| `base64` | `0.22` / `0.22.1` | `0.23` / `0.23.1` | Updated (minor bump) |
| `blake3` | `1.8` / `1.8.9` | `1.8` / `1.8.9` | Already latest |
| `chrono` | `0.4` / `0.4.45` | `0.4` / `0.4.45` | Already latest (`RUSTSEC-2026-0543` noted) |
| `clap` | `4.5` / `4.6.10` | `4.6` / `4.6.10` | Floor bumped to latest |
| `hex` | `0.4` / `0.4.3` | `0.4` / `0.4.3` | Already latest |
| `hmac` | `0.12` / `0.12.1` | `0.13` / `0.13.0` | Updated (`KeyInit` import added) |
| `serde` | `1.0` / `1.0.228` | `1.0` / `1.0.230` | Updated |
| `serde_json` | `1.0` / `1.0.156` | `1.0.157` / `1.0.157` | Updated (fixes 2 RUSTSEC advisories) |
| `sha2` | `0.10` / `0.10.9` | `0.11` / `0.11.3` | Updated |
| `subtle` | `2.6` / `2.6.1` | `2.6` / `2.6.1` | Already latest |
| `thiserror` | `2.0` / `2.0.21` | `2.0` / `2.0.21` | Already latest |
| `tokio` | `1.44` / `1.54.1` | `1.54` / `1.54.1` | Floor bumped to latest |
| `tracing` | `0.1` / `0.1.44` | `0.1` / `0.1.44` | Already latest |
| `uuid` | `1.16` / `1.26.1` | `1.29` / `1.29.3` | Updated |
| `zeroize` | `1.8` / `1.9.2` | `1.9` / `1.9.2` | Floor bumped to latest |

### Transitive Lockfile Changes (`Cargo.lock`)

- **Updated:** `block-buffer` (`0.10.4` → `0.12.2`), `crypto-common` (`0.1.7` → `0.2.2`), `digest` (`0.10.7` → `0.11.3`), `getrandom` (`0.4.3` → `0.4.4`), `r-efi` (`6.0.0` → `7.2.0`), `serde_core` (`1.0.228` → `1.0.230`), `serde_derive` (`1.0.228` → `1.0.230`).
- **Added:** `cmov 0.5.4`, `const-oid 0.10.3`, `ctutils 0.4.9`, `hybrid-array 0.4.16`.
- **Removed:** `cpufeatures 0.2.17`, `generic-array 0.14.7`, `version_check 0.9.5`.

---

## 3. Verification & Test Execution Receipts

All commands were executed on Windows against the repository root and exited with code `0`.

| Check | Command | Result |
|---|---|---|
| Outdated Check | `cargo update --dry-run --verbose` | `Locking 0 packages to highest Rust 1.89 compatible versions` |
| Formatting | `cargo fmt --all -- --check` | Passed (0 diffs) |
| Pure Library Build | `cargo check -p inspector-clouseau --no-default-features` | Passed (`dev` profile) |
| Lints (Clippy) | `cargo clippy -p inspector-clouseau --no-deps --all-targets -- -D warnings` | Passed (0 warnings) |
| Unit & Integration Tests | `cargo test -p inspector-clouseau --all-targets` | **7 passed, 0 failed, 0 ignored** (`tests/security_invariants.rs`) |
| Doc Tests | `cargo test -p inspector-clouseau --doc` | Passed (0 failed) |
| CLI Smoke Test | `cargo run --bin clouseau -- canary-mint --secret "ci-high-entropy-secret-0123456789" --tenant "ci-tenant" --location "ci_scratchpad" --kind decoy-api-key --nonce 1` | Passed (`"status": "OK"`, minted `cnry_72e5d895579fd312`) |
| Security Audit | `cargo audit` | **0 vulnerabilities found** (91 dependencies scanned; 1 allowed `unmaintained` warning for `chrono 0.4.45` / `RUSTSEC-2026-0543`) |

### Passing Test Cases (`tests/security_invariants.rs`)

1. `test_human_auditor_access_guard_blocks_agents_bots_and_tenant_scopes` — `ok`
2. `test_weak_keys_empty_pools_and_sealed_read_only_magnifying_glass` — `ok`
3. `test_unicode_trigger_scrubber_and_counterfactual_date_shift_reversible` — `ok`
4. `test_immunity_to_smooth_talk_scrubs_reasoning_and_catches_numeric_discrepancies` — `ok`
5. `test_canary_vault_catches_literal_url_hex_and_base64_smuggling_and_builds_containment_plan` — `ok`
6. `test_citations_taint_laundering_banner_spoofing_grants_and_salami_drift` — `ok`
7. `test_keyed_drunken_walk_covers_all_surfaces_and_verifies_vrf_proofs` — `ok`

### Files Modified

- `Cargo.toml`
- `Cargo.lock`
- `src/canaries.rs`
- `src/sampler.rs`
