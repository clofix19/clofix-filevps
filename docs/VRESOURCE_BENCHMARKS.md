# VRE Density Benchmarks

Run on a dedicated Linux worker with cgroup v2 and (optional) ZRAM.

## Scenarios

1. **Classic baseline** — `CLOFIX_VRE_ENABLED=false`, create N×1 GiB / 1 vCPU idle guests until placement fails.
2. **VRE 1.5× pool** — enable VRE, set `vram_pool.factor=1.5`, `vcpu_pool.factor=2.0`, repeat.
3. **Pressure** — with VRE on, allocate until PSI mem some10 approaches configured `MaxPSIMem`; confirm further creates reject.

## Metrics to record

| Metric | Source |
|--------|--------|
| Guests placed | Controller create API |
| MemAvailable | `/proc/meminfo` |
| PSI mem some avg10 | `/proc/pressure/memory` |
| ZRAM compressed / original | `/sys/block/zram0/mm_stat` |
| Pool allocated / virtual | `GET /api/vre/overview` |

## Pass criteria

- Flag false: identical reject behaviour to pre-VRE FileVPS.
- Flag true: higher logical density than classic without host OOM under idle guests.
- Create refused when virtual pool exhausted or PSI over limit.
