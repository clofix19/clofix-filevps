# VRE Implementation Tasks

Track completion against the CloFix VRE plan. Mark items done only after code + tests land.

## Phase 1 — Capability + docs

- [x] `VRESOURCE_ARCHITECTURE.md`
- [x] `VRESOURCE_TASKS.md`
- [x] `VRESOURCE_LIMITATIONS.md`
- [x] Worker kernel capability probe (`vresource.ProbeCapabilities`)
- [x] Capability report on heartbeat when VRE enabled

## Phase 2 — Build gate + pools

- [x] `CLOFIX_VRE_ENABLED` default false (worker + controller + Compose/`.env.example`)
- [x] Virtual vRAM/vCPU pool accounting
- [x] Live config apply when gate true
- [x] Reject shrink below allocated

## Phase 3 — Cgroups

- [x] `cpu.weight`, optional burst, `memory.high`, `memory.oom.group`
- [x] Live resize write path (validate → apply → verify)

## Phase 4 — Reclaim + admission

- [x] Pressure-aware reclaim helper
- [x] VRE admission path (pool + PSI) when enabled

## Phase 5 — ZRAM engine

- [x] Algo / mem_limit / stats / safe reconfig wrap

## Phase 6 — Guest visibility

- [x] Dynamic meminfo refresh from cgroup current + memory.stat
- [x] Guest cpuinfo bind matching vCPU
- [x] Guest /proc/stat from cgroup cpu.stat
- [x] Guest /sys/devices/system/cpu for nproc/lscpu
- [x] Heartbeat refresh of guest visibility overlays
- [x] In-place rewrite of bind-mounted proc files (rename left guests on a stale inode)
- [x] Per-VPS `cpuset.cpus` so `nproc` / `sched_getaffinity` match vCPU
- [x] ConnectX terminal sessions placed in the VPS cgroup
- [x] Dashboard RAM excludes page cache (`free`-style used)

## Phase 7 — Optimizer

- [x] Unified optimizer loop (interval, cooldown)

## Phase 8 — Admin UI/API

- [x] Gated `/vre` page + `/api/vre/*`
- [x] Hide menu when flag false
- [x] Sched sync from VRE settings

## Phase 9 — Recovery

- [x] Pool restore after worker restart from instance inventory
- [x] Resize transaction helpers

## Phase 10 — Tests + remaining docs

- [x] Unit tests for pool / gate / scheduler VRE mode
- [x] `VRESOURCE_BENCHMARKS.md` skeleton
