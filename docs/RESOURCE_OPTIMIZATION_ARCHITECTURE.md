# CloFix Automatic Resource Optimization — Architecture

## Principle

**Allocate virtually. Consume on demand. Reclaim automatically.**

The optimizer extends the existing Virtual Resource Engine (`worker/internal/vresource`). It does not replace cgroup limits, placement, or ZRAM device management.

## Layers

```
Admin UI (VRE → Optimization)
        ↓
Controller /api/vre/optimization*
        ↓ HeartbeatResponse.VRE
Worker vresource.Engine
        ├── Pool (logical seats)
        ├── Optimizer (this document)
        ├── ZRAM engine
        └── cgroup v2 enforcement (lifecycle)
```

## Optimization cycle

1. Collect host + per-VPS cgroup stats (`memory.*`, `cpu.*`, PSI, ZRAM mm_stat).
2. Skip if paused, disabled, or host has ample free RAM below pressure thresholds.
3. Score VPS candidates (inactive file, inactive anon, reclaimable slab) while protecting active working sets.
4. Bounded `memory.reclaim` per VPS / parent (capability-gated).
5. Allow kernel to push cold anon into shared ZRAM under `memory.swap.max`.
6. Tune CPU weights/bursts only when CPU optimization is enabled and pressure warrants it.
7. Record success/skip/fail, apply cooldown/backoff, update dashboard history.

## Modes

| Mode | Monitor interval | Reclaim aggressiveness |
|------|------------------|------------------------|
| balanced | 60s | conservative |
| aggressive | 30s | moderate |
| max_density | 10s | higher bounded targets |

Intervals are polling frequencies, not mandatory reclaim frequencies.

## Safety

Host reserve, mem/CPU PSI caps, max reclaim bytes/cycle, concurrent reclaim limit, per-VPS cooldown, ZRAM mem_limit, swap thrashing / refault heuristics, automatic pause on repeated failures.

## Non-goals

No global `drop_caches`, no killing healthy processes, no silent vRAM/vCPU shrink, no counting ZRAM as RAM, no unsafe ZRAM reset while active.
