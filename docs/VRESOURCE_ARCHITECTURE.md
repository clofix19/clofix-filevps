# Virtual Resource Engine (VRE) Architecture

## Purpose

CloFix FileVPS already enforces per-guest limits with cgroup v2 (`memory.max`, `cpu.max`, `memory.swap.max`) and places VPS with `MaxRAMCommit=1.0` against host `MemAvailable`. The Virtual Resource Engine adds **logical virtual pools** (vRAM / vCPU), pressure-aware admission, host ZRAM management, guest visibility refresh, and an admin dashboard—without KVM/QEMU.

## Build / deploy gate

| Flag | Default | Effect |
|------|---------|--------|
| `CLOFIX_VRE_ENABLED` / `vre.enabled` | `false` | Master switch at provider image or Compose build |

- **false:** no VRE menu, `/api/vre/*` returns 404, worker does not init pools/optimizer, classic placement.
- **true:** dashboard + APIs + worker VRE path active. Runtime pool sizes apply only after this flag is true.

## Components

```
Admin UI (/vre) → Controller /api/vre → vre.json + HeartbeatResponse.VRE
                                          ↓
                                    Worker vresource.Engine
                                          ├── pool (logical vRAM/vCPU seats)
                                          ├── cgroup enforcement (physical)
                                          ├── ZRAM (host-wide, not counted as RAM)
                                          ├── reclaim / optimizer loops
                                          └── guest bind meminfo/cpuinfo
```

## Placement when VRE is on

1. Admit against **virtual pool remaining** (logical seats), not full physical RAM commit.
2. Still reject when host **memory PSI** or free headroom breaches safety thresholds.
3. Physical pages remain demand-faulted by the kernel under cgroup limits.
4. ZRAM logical size is informational only and never added to usable RAM.

## Package layout

- Worker: `worker/internal/vresource/`
- Controller: `admin/internal/server/vre.go`
- Shared capacity fields: `worker/pkg/scheduler.Capacity` (`VREEnabled`, pool snapshots)

## Safety invariants

- Never count ZRAM as physical RAM.
- Never use global `drop_caches`.
- Skip `memory.min` / aggressive `memory.low` for shared multi-tenant VPS.
- Pool shrink refused when below currently allocated seats.
- Build flag false keeps classic `DefaultConfig()` behaviour.
