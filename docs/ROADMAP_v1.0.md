# Inspector Clouseau — Operations Guide & Roadmap (`v1.0`)

| Metadata Field | Value |
| :--- | :--- |
| **Document Version** | `v1.0` |
| **Date** | `2026-12-09` |
| **Target Release** | `v0.1.0` -> `v0.2.0` |

---

## 1. Running Low-Volume Unpredictable Patrols (`v0.1.0`)

`inspector-clouseau` supports three execution modes depending on your workload volume:

1. **Low-Volume Autonomous Background Patrol (`async-patrol` feature)**:
   - Uses `LowVolumePatrolConfig` + `spawn_low_volume_patrol(...)`.
   - Default cadence: **30.0 to 60.6 minutes** between VRF-jittered stumbles (~1–2 random checks per hour, zero CPU while sleeping).
   - For ultra-low-volume workloads, raise `base_delay_ms` (e.g., `7_200_000` for a 2-hour floor or `10_800_000` for a 3-hour floor).
2. **On-Demand Spot-Stumble via CLI (`cli` feature)**:
   - Run `clouseau stumble --secret <SECRET> --candidates-file ./candidates.json` on demand or from CI/CD pipelines.
3. **Embedded Library Mode (`default-features = false`)**:
   - Call `InspectorClouseauEngine::stumble_and_inspect(...)` directly inside any Rust service with zero async runtime dependencies.

---

## 2. Planned Enhancements (`v0.2.0` Roadmap)

1. **"Cato Surprise Attack" Synthetic Chaos Drills**:
   - Add an air-gapped synthetic drill generator (`clouseau drill`) that injects controlled salami-slicing drift, tampered citations, and encoded decoy canaries into isolated mock buffers to continuously verify detection and self-healing coverage without touching production state.
2. **OpenTelemetry / Grafana Region Annotations Exporter**:
   - Optional feature to emit structured OTel spans and Grafana region annotations for every WORM case receipt so operators can correlate unpredictable spot-stumbles with service latency and error metrics.
3. **High-Signal `S0` Canary Exfiltration Webhook / Alert Hook**:
   - Keep operational `S2` drift silent via automated self-healing plans while routing `S0CriticalSafety` canary exfiltration alerts to a dedicated urgent webhook/alert sink.
4. **Periodic 7-Day Canary Entropy Rotation**:
   - Automatically rotate un-tripped decoy honeytokens on a configurable cadence (e.g., every 7 days) in addition to immediate rotation upon tripwire activation.
5. **`crates.io` Publication & `v0.1.0` Release Tag**:
   - Publish `inspector-clouseau` `v0.1.0` to `crates.io` with prebuilt GitHub Release binaries for Linux, macOS, and Windows.
