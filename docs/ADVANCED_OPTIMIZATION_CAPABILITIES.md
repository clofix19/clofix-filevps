# Advanced Capabilities Catalog (1–40)

See also `KERNEL_COMPATIBILITY_MATRIX.md` and `worker/pkg/vresource/advanced.go` (`AllAdvancedCapabilityIDs`).

**vRAM 1–10:** ksm, damon_monitor, damon_reclaim, mglru, thp, fragmentation, numa_memory, adaptive_swappiness, refault_analysis, allocator_release  

**vCPU 11–20:** adaptive_cpu_weight, cpu_cache_locality, smt_aware, numa_cpu, context_switch, run_queue, cpu_wakeup, cpu_timer, cpu_freq, cpu_interrupt  

**ZRAM 21–30:** zram_multi_comp, zram_recompress, zram_adaptive_policy, zram_idle_tracking, zram_huge_page, zram_allocator_compact, zram_same_filled, zram_capacity_pressure, zram_compression_cost, zram_adaptive_recompress  

**Policy 31–40:** adaptive_interval, benefit_analysis, hotspot_detection, workload_aware, usage_trend, auto_backoff, optimization_budget, adaptive_reclaim_batch, efficiency_score, auto_policy_tuning  

Statuses: `ENABLED | DISABLED | UNSUPPORTED | MONITOR_ONLY | RUNNING | PAUSED | FAILED`.
