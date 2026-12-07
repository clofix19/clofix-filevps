# Kernel Compatibility Matrix — Advanced Optimization V2

Status is assigned only after a successful runtime probe. Missing sysfs/proc nodes → `UNSUPPORTED`.

| Cap ID | Feature | Probe path(s) | Default status | Notes |
|--------|---------|---------------|----------------|-------|
| ksm | KSM | `/sys/kernel/mm/ksm` | DISABLED | No cross-tenant merge; `AllowKSM` required |
| damon_monitor | DAMON | `/sys/kernel/mm/damon` | MONITOR_ONLY | Bounded sampling |
| damon_reclaim | DAMON reclaim | `damon_reclaim` module / sysfs | DISABLED | Host-wide; `AllowDAMONReclaim` + host-wide flag |
| mglru | Multi-gen LRU | `/sys/kernel/mm/lru_gen` | MONITOR_ONLY | Prefer kernel reclaim |
| thp | Transparent hugepages | `/sys/kernel/mm/transparent_hugepage` | DISABLED / observe | No indiscriminate global toggle |
| fragmentation | Buddy / compact | `/proc/buddyinfo`, `vm.compact_memory` | MONITOR_ONLY | Compact only if admin allows |
| numa_memory | NUMA mem | `/sys/devices/system/node` | ENABLED (skip if 1 node) | Locality stats |
| adaptive_swappiness | Swappiness | `/proc/sys/vm/swappiness` | DISABLED | Prefer cgroup reclaim |
| refault_analysis | Workingset refault | `memory.stat` workingset_* | ENABLED | Feeds backoff |
| allocator_release | Allocator release | N/A (policy) | MONITOR_ONLY | CloFix-owned only |
| adaptive_cpu_weight | CPU weight | cgroup `cpu.weight` | ENABLED | Never shrinks `cpu.max` |
| cpu_cache_locality | Cache topology | `/sys/.../cpu0/cache` | MONITOR_ONLY | |
| smt_aware | SMT | `/sys/.../cpu/smt`, siblings | ENABLED | SMT ≠ full cores in scoring |
| numa_cpu | NUMA CPU | node sysfs | ENABLED (skip if 1) | |
| context_switch | Context switch | soft metrics | MONITOR_ONLY | |
| run_queue | Runqueue / PSI | `/proc/pressure/cpu` | MONITOR_ONLY | |
| cpu_wakeup | Wakeup | policy | MONITOR_ONLY | CloFix loops only |
| cpu_timer | Timer | policy | MONITOR_ONLY | CloFix loops only |
| cpu_freq | cpufreq | `/sys/devices/system/cpu/*/cpufreq` | MONITOR_ONLY | Admin `AllowCPUFreq` |
| cpu_interrupt | IRQ affinity | `/proc/irq` | MONITOR_ONLY | Admin `AllowIRQAffinity` |
| zram_* | ZRAM advanced | `/sys/block/zram0/{recomp*,idle,compact}` | gated | Never unsafe active reset |
| adaptive_interval … auto_policy_tuning | Software policy | always | ENABLED when Advanced on | No entitlement cuts |

## Probe rules

1. Never mark `ENABLED` without probe success (and admin allow for blast-radius actions).
2. `MONITOR_ONLY` may run when the feature exists but action is unsafe by default.
3. Worker heartbeat `VREAdv*` counters reflect live probe aggregates; controller capability list is configured intent until workers report.
