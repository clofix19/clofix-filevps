# Advanced Optimization V2 Safety Rules

Hard guards enforced in action executors and config normalize:

| Rule | Enforcement |
|------|-------------|
| No OOM-kill-as-optimization | Reclaim uses `memory.reclaim` only; never lowers `memory.max` as “opt” |
| No VPS restart | No lifecycle calls from optimizer |
| No silent vCPU shrink | Never write lower `cpu.max` entitlement |
| No dedicated CPU reservation | Weights only within fairness |
| No cross-tenant KSM | `AllowKSMCrossTenant` forced false unless `AllowKSM`; scan bounded |
| No host THP/swappiness/IRQ/cpufreq without admin | Default DISABLED / MONITOR_ONLY |
| No unsafe ZRAM reset while active | `EnsureZRAMEngine` refuses resize when active |
| ZRAM ≠ RAM | Pool accounting excludes ZRAM; savings from `mm_stat` only |
| Optimizer budget | Skip reclaim when engine RSS exceeds `MaxOptimizerRSSMB` |
| Working-set protection | Cap reclaim ≤ half of current for running VPS; majfault/refault → backoff |
| Config rollback | Admin `POST /api/vre/rollback` restores prior JSON |
