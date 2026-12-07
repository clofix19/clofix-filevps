# Advanced Optimization API

Admin-only (existing VRE gate).

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/api/vre/optimization` | Policy + live counters + advanced aggregates |
| PUT | `/api/vre/optimization` | Update policy including `advanced` object |
| GET | `/api/vre/optimization/capabilities` | Capability IDs, configured intent, worker probe summaries |
| POST | `/api/vre/optimization/run` | Optimize Now (`force_run_seq`) |
| POST | `/api/vre/optimization/pause` / `resume` | Pause control |

Worker heartbeat `Capacity` fields: `vre_adv_enabled`, `vre_adv_efficiency_score`, `vre_adv_supported_caps`, `vre_adv_enabled_caps`, `vre_adv_unsupported_caps`, `vre_adv_physical_ram_saved`, `vre_adv_workload_profile`.

`Engine.Overview()` includes `advanced` telemetry for local/debug APIs.
