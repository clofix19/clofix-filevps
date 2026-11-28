# VRE Limitations

## Shared kernel

FileVPS guests share the host kernel. VRE does **not** provide hardware CPUID spoofing, nested virtualization, or isolated page tables. Guests that probe `/proc/cpuinfo` see synthetic fields when the cpuinfo bind is mounted; other sysfs/proc nodes remain host-backed unless FUSE virtualfs ships later.

## Not a hypervisor

Logical vRAM overcommit relies on demand paging + cgroup limits + reclaim. Pathological simultaneous working sets can still pressure the host; PSI gates and host reserve exist to reduce that risk, not eliminate it.

## ZRAM

- Host-wide shared `zram0` only (no per-VPS zram devices).
- Logical ZRAM size is **never** counted as physical RAM in pool math.
- Destructive reset is refused while swap is in use.

## Guest visibility (bind milestone)

Phase-1 guest visibility uses bind mounts of host-written files over `/proc/meminfo` and optionally `/proc/cpuinfo`. Full FUSE ProcFS/SysFS is a follow-on milestone.

## Build gate

Providers who ship with `CLOFIX_VRE_ENABLED=false` have no dashboard entry and no engine. Enabling requires a rebuild/redeploy of the stack with the flag set—not a runtime Settings toggle of the master gate.

## Access control

The VRE dashboard and `/api/vre/*` APIs are **CloFix platform admin only**. Account root users and IAM users cannot view or change VRE settings (menu hidden; page redirects; API returns 403).

## CPU overcommit

vCPU seats are logical quotas (`cpu.max` / weight). Burst and weight improve fairness but cannot create physical cores.
