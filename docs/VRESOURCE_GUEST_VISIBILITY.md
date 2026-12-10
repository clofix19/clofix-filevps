# VPS Virtual Resource Visibility

Every FileVPS guest presents its **configured** vRAM / vCPU through normal Linux utilities, backed by **live cgroup v2 statistics** (not command wrappers, not hardcoded usage).

## Guest utilities covered

| Utility / path | Source |
|----------------|--------|
| `free -m` / `free -h` | Bind-mounted `/proc/meminfo` |
| `top` / `htop` | `/proc/meminfo` + `/proc/stat` + real `/proc/[pid]` |
| `nproc` | CPU affinity from the VPS cgroup `cpuset.cpus` (`ceil(vCPU)` host CPUs) |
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

Refreshes rewrite the bind-mounted files **in place** (truncate + write). A
write-then-rename would replace the inode, and the guest's bind mount would keep
showing the stale first copy (e.g. `free` stuck at 0 used).

### CPU affinity

`nproc` and `sched_getaffinity()` read the process CPU mask, not sysfs. Each VPS
cgroup therefore gets `cpuset.cpus` with `ceil(vCPU)` host CPUs; the first CPU
is derived from the VPS id so guests spread across the host. Set on start and on
live resize. When the host lacks the cpuset controller, only `cpu.max` applies
and `nproc` shows host CPUs.

### Processes started from outside

ConnectX browser terminals, `fx exec` and service actions enter the guest with
`nsenter`. They are started inside the VPS cgroup (`CgroupFD`), so they inherit
its cpuset, count against its RAM/CPU limits and see the same values as guest
processes.

### Dashboard RAM

VPS Details / metrics report `memory_current_bytes` as cgroup `memory.current`
minus page cache (`memory.stat` `file`), matching `free` "used". Page cache is
reclaimed before the VPS limit is reached; limits are unchanged.

## Limits

This is a bind-mounted virtual ProcFS/SysFS layer on shared-kernel FileVPS, not a full FUSE namespace. Other `/proc` and `/sys` nodes remain the guest mount of host kernel interfaces except the overlays above.

Processes started via `docker exec` into the worker container and then `nsenter` (debugging) are outside the VPS cgroup and still see host CPUs.

See also [vps-guest-runtime.md](vps-guest-runtime.md) for init, auto-tune and kernel tuning.
