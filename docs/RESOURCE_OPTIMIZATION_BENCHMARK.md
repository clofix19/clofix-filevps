# Resource Optimization Benchmarks

## Density ladder

On a dedicated Linux worker, place N idle then mixed workloads at N ∈ {10, 25, 50, 100, 200} (as hardware allows).

| Metric | Source |
|--------|--------|
| Physical RAM used | MemTotal − MemAvailable |
| vRAM allocated | pool snapshot |
| Memory reclaimed | optimizer history sum |
| ZRAM effective savings | original − mem_used |
| CPU util / PSI | capacity heartbeat |
| OOM / throttle events | memory.events / cpu.stat |
| App p50/p95/p99 | workload harness |

## Pass criteria

- Density with optimization ≥ density without, at equal or better latency SLO.
- No silent vRAM/vCPU shrink.
- Engine self CPU < 2% average on idle host.
- No global drop_caches; no healthy process kills.
