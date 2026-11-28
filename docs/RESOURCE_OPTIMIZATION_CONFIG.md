# Resource Optimization Configuration

Master gate: `CLOFIX_VRE_ENABLED=true` (same as VRE).

## JSON fields (`vre.json` / heartbeat)

```json
{
  "optimize_ram": true,
  "optimize_cpu": true,
  "optimization": {
    "enabled": true,
    "paused": false,
    "mode": "balanced",
    "interval_sec": 0,
    "max_reclaim_mb": 128,
    "max_concurrent_reclaims": 2,
    "min_reclaim_interval_sec": 30,
    "vps_cooldown_sec": 120,
    "max_psi_mem": 25,
    "max_psi_cpu": 40,
    "max_swap_activity": 50,
    "host_free_skip_mb": 1024,
    "backoff_sec": 120,
    "disabled_vps": []
  },
  "zram": {
    "enabled": true,
    "size_mb": 4096,
    "algorithm": "lz4",
    "mem_limit_mb": 2048,
    "priority": 100
  }
}
```

### Modes

- `balanced` — interval 60s if `interval_sec` is 0
- `aggressive` — interval 30s
- `max_density` — interval 10s

Explicit `interval_sec` overrides mode default.

### Admin actions

- Enable / Disable / Pause / Resume
- Mode select
- Optimize Now (`POST /api/vre/optimization/run`)
- Per-VPS disable via `disabled_vps`
