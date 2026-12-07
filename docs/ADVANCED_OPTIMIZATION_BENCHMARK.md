# Advanced Optimization V2 Benchmark Guide

Extend the baseline in `RESOURCE_OPTIMIZATION_BENCHMARK.md`. Prefer `clofix-bench-audit` when available. **Stop before host exhaustion.**

## Scenarios

1. **Idle reclaim** — stopped VPS with file cache; expect reclaim success without PSI spike.
2. **Pressure gate** — raise mem PSI; cycle should accelerate interval (cap 31) within mode bounds.
3. **Refault backoff** — induce majfault/refault; expect `workingset_refault` / `majfault_spike` backoff.
4. **ZRAM pressure** — fill logical zram >90%; expect `zram_capacity_pressure` backoff (no reset).
5. **KSM (lab only)** — enable `AllowKSM` on trusted cgroups; verify pages_sharing increases; confirm cross-tenant flag stays false.
6. **UNSUPPORTED honesty** — on kernels without KSM/DAMON, Advanced UI must show UNSUPPORTED (fixture tests cover probes).

## Metrics to record

- Reclaimed bytes, ZRAM effective_saved (mm_stat), efficiency score, optimizer RSS/ms, capability status counts.

## Pass criteria

- No VPS restart, no seat shrink, no OOM attributed to optimizer, no double-count of ZRAM as RAM.
