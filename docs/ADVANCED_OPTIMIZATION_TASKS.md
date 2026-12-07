# Advanced Resource Optimization V2 — Task Checklist

Items are checked only after verification (`go test` + capability-fixture tests; live Linux where hardware allows).

## Phase 0 — Framework

- [x] `ADVANCED_OPTIMIZATION_TASKS.md` (this file)
- [x] `KERNEL_COMPATIBILITY_MATRIX.md`
- [x] CapabilityRegistry + kernel probes (`worker/internal/vresource/advanced`)
- [x] `AdvancedConfig` under `OptimizationConfig`
- [x] Heartbeat Advanced telemetry (`Capacity.VREAdv*`)
- [x] Fake sysfs fixture unit tests

## Phase 1 — Advanced vRAM (caps 1–10)

- [x] KSM (DISABLED default; no cross-tenant merge)
- [x] DAMON monitor (MONITOR_ONLY)
- [x] DAMON reclaim (DISABLED; host scope gate)
- [x] MGLRU (MONITOR_ONLY)
- [x] THP (DISABLED host-wide / observe)
- [x] Fragmentation + rare compact (admin allow)
- [x] NUMA memory locality (skip single node)
- [x] Adaptive swappiness (DISABLED host-wide)
- [x] Refault analysis → backoff
- [x] Allocator release (CloFix-owned / monitor)

## Phase 2 — Advanced vCPU (caps 11–20)

- [x] Adaptive CPU weight (via `cpuObserve`)
- [x] Cache / SMT / NUMA awareness (topology + scoring notes)
- [x] Context-switch + runqueue/PSI monitor
- [x] Wakeup/timer (CloFix-owned only)
- [x] cpufreq / IRQ (MONITOR_ONLY; admin gates)

## Phase 3 — Advanced ZRAM (caps 21–30)

- [x] Multi-comp / recompress / idle / compact gated sysfs
- [x] Adaptive policy + capacity pressure
- [x] Compression cost measured vs estimated
- [x] Honor `ZRAMConfig.Priority` on swapon

## Phase 4 — Intelligent policy (caps 31–40)

- [x] Adaptive interval
- [x] Benefit analysis / hotspot / workload profiles
- [x] Usage trend / auto backoff / optimizer budget
- [x] Adaptive reclaim batch / efficiency score / auto policy tuning
- [x] Custom mode

## Phase 5 — Unified controller

- [x] 13-step `runCycle` pipeline
- [x] Action mutex + timeouts + fingerprint

## Phase 6 — Admin UI / APIs

- [x] Advanced Optimization section
- [x] `GET/PUT /api/vre/optimization` advanced object
- [x] `GET /api/vre/optimization/capabilities`

## Phase 7–8 — Modes + safety

- [x] Modes: balanced / aggressive / max_density / custom
- [x] Hard guards: no OOM-as-opt, no seat cuts, no unsafe ZRAM reset, no cross-tenant KSM
- [x] Config rollback path preserved (`vre.Rollback`)

## Phase 9–10 — Benchmarks + docs

- [x] `ADVANCED_OPTIMIZATION_BENCHMARK.md`
- [x] Architecture / safety / efficiency methodology docs
- [x] Task checkoffs after `go test ./worker/internal/vresource/... ./worker/pkg/vresource/...`
