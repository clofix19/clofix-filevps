# VRE Limitations

## Shared kernel

FileVPS guests share the host kernel. VRE does **not** provide hardware CPUID spoofing, nested virtualization, or isolated page tables. Guests that probe `/proc/cpuinfo` see synthetic fields when the cpuinfo bind is mounted; other sysfs/proc nodes remain host-backed unless FUSE virtualfs ships later.

## Not a hypervisor

Logical vRAM overcommit relies on demand paging + cgroup limits + reclaim. Pathological simultaneous working sets can still pressure the host; PSI gates and host reserve exist to reduce that risk, not eliminate it.

## ZRAM

- Host-wide shared `zram0` only (no per-VPS zram devices).
- Logical ZRAM size is **never** counted as physical RAM in pool math.
- Destructive reset is refused while swap is in use.

## Guest visibility

Virtual ProcFS/SysFS overlays (bind mounts) cover `/proc/meminfo`, `/proc/cpuinfo`, `/proc/stat`, and `/sys/devices/system/cpu/` so `free`, `top`/`htop`, `nproc`, and `lscpu` report configured vRAM/vCPU with live cgroup-backed usage. See `VRESOURCE_GUEST_VISIBILITY.md`. Remaining `/proc` and `/sys` nodes are still shared-kernel views (not a full FUSE virtual filesystem).

## Build gate

Providers who ship with `CLOFIX_VRE_ENABLED=false` have no dashboard entry and no engine. Enabling requires a rebuild/redeploy of the stack with the flag set—not a runtime Settings toggle of the master gate.

## Access control

The VRE dashboard and `/api/vre/*` APIs are **CloFix platform admin only**. Account root users and IAM users cannot view or change VRE settings (menu hidden; page redirects; API returns 403).

## CPU overcommit

vCPU seats are logical quotas (`cpu.max` / weight). Burst and weight improve fairness but cannot create physical cores.
