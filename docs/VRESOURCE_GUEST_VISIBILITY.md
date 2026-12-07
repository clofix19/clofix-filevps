# VPS Virtual Resource Visibility

Every FileVPS guest presents its **configured** vRAM / vCPU through normal Linux utilities, backed by **live cgroup v2 statistics** (not command wrappers, not hardcoded usage).

## Guest utilities covered

| Utility / path | Source |
|----------------|--------|
| `free -m` / `free -h` | Bind-mounted `/proc/meminfo` |
| `top` / `htop` | `/proc/meminfo` + `/proc/stat` + real `/proc/[pid]` |
| `nproc` | `/sys/devices/system/cpu/online` |
| `lscpu` | `/proc/cpuinfo` + `/sys/devices/system/cpu/*` |
| `/proc/meminfo` | Configured MemTotal; free/available/active from `memory.current` + `memory.stat` |
| `/proc/cpuinfo` | One processor block per configured vCPU |
| `/proc/stat` | `cpu` / `cpuN` jiffies derived from `cpu.stat` (usec) |
| `/sys/devices/system/cpu/` | Virtual topology (`online`, `present`, `cpuN/topology`) |

## Implementation

Host-side files under the instance directory are rewritten on start and refreshed on heartbeats, then bind-mounted into the guest by `fx-init`:

- `--meminfo-file` → `/proc/meminfo`
- `--cpuinfo-file` → `/proc/cpuinfo`
- `--stat-file` → `/proc/stat`
- `--cpu-sysfs-dir` → `/sys/devices/system/cpu`

Configured totals never shrink due to optimization. Usage fields move with real cgroup consumption.

## Limits

This is a bind-mounted virtual ProcFS/SysFS layer on shared-kernel FileVPS, not a full FUSE namespace. Other `/proc` and `/sys` nodes remain the guest mount of host kernel interfaces except the overlays above.
