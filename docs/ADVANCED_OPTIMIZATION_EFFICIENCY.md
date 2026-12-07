# Efficiency Score Methodology

Published formula (UI + heartbeat):

```
score = clamp(0, 100, 50 + 0.5 * physical_RAM_saved_MiB - overhead_ms / 10)
```

- **physical_RAM_saved_MiB**: measured only (cgroup reclaim progress proxies, KSM `pages_sharing`, ZRAM mem_used deltas after compact/recompress). Estimated values are tagged `measured=false` and do not inflate the score.
- **overhead_ms**: EMA of optimizer cycle wall time.
- **ZRAM** compressed size is never added to “RAM saved” as if it were physical RAM; only allocator/mem_used reductions count when measured.

Caps reporting `efficiency_score` expose the same formula string via `AdvancedTelemetry.EfficiencyMethodology`.
