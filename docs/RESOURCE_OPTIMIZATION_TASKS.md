# Resource Optimization Tasks

## Docs

- [x] RESOURCE_OPTIMIZATION_ARCHITECTURE.md
- [x] RESOURCE_OPTIMIZATION_CONFIG.md
- [x] RESOURCE_OPTIMIZATION_TASKS.md
- [x] RESOURCE_OPTIMIZATION_TESTS.md
- [x] RESOURCE_OPTIMIZATION_BENCHMARK.md
- [x] RESOURCE_OPTIMIZATION_LIMITATIONS.md

## Engine

- [x] Optimization modes (balanced / aggressive / max_density) — verified `TestModeIntervalDefaults`, `TestReclaimTargetByMode`
- [x] Safety controls (PSI, reclaim bounds, cooldown, backoff, pause) — verified `TestOptimizerSkipWhenPaused`
- [x] Per-VPS cgroup memory.stat analysis + bounded reclaim — `cgroupstats.go` + `optimizer.runCycle`
- [x] CPU pressure / weight-burst awareness — `cpuObserve`
- [x] ZRAM stats + effective savings accounting — `ReadZRAMStats.EffectiveSaved`
- [x] Optimize Now + pause/resume — ForceRunSeq + `/api/vre/optimization/*`
- [x] Per-VPS disable list — `disabled_vps`
- [x] Operation history (success / fail / skip) — verified `TestOptimizerHistoryBounded`, `TestOptimizerStatusCounters`

## API / UI

- [x] `/api/vre/optimization` GET/PUT
- [x] `/api/vre/optimization/run|pause|resume`
- [x] Dashboard Optimization panel (graphs + numbers + controls)

## Tests

- [x] Mode interval defaults
- [x] Safety skip when paused / force-run seq
- [x] History / counter unit tests
- [x] `go test ./pkg/vresource/ ./internal/vresource/ ./pkg/scheduler/`
