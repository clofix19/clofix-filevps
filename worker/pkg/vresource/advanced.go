package vresource

// Capability status values for Advanced Optimization V2.
const (
	CapEnabled     = "ENABLED"
	CapDisabled    = "DISABLED"
	CapUnsupported = "UNSUPPORTED"
	CapMonitorOnly = "MONITOR_ONLY"
	CapRunning     = "RUNNING"
	CapPaused      = "PAUSED"
	CapFailed      = "FAILED"
)

// Capability IDs 1–40.
const (
	CapKSM                   = "ksm"
	CapDAMONMonitor          = "damon_monitor"
	CapDAMONReclaim          = "damon_reclaim"
	CapMGLRU                 = "mglru"
	CapTHP                   = "thp"
	CapFragmentation         = "fragmentation"
	CapNUMAMemory            = "numa_memory"
	CapAdaptiveSwappiness    = "adaptive_swappiness"
	CapRefaultAnalysis       = "refault_analysis"
	CapAllocatorRelease      = "allocator_release"
	CapAdaptiveCPUWeight     = "adaptive_cpu_weight"
	CapCPUCacheLocality      = "cpu_cache_locality"
	CapSMTAware              = "smt_aware"
	CapNUMACPU               = "numa_cpu"
	CapContextSwitch         = "context_switch"
	CapRunQueue              = "run_queue"
	CapCPUWakeup             = "cpu_wakeup"
	CapCPUTimer              = "cpu_timer"
	CapCPUFreq               = "cpu_freq"
	CapCPUInterrupt          = "cpu_interrupt"
	CapZRAMMultiComp         = "zram_multi_comp"
	CapZRAMRecompress        = "zram_recompress"
	CapZRAMAdaptivePolicy    = "zram_adaptive_policy"
	CapZRAMIdleTracking      = "zram_idle_tracking"
	CapZRAMHugePageAnalysis  = "zram_huge_page"
	CapZRAMAllocatorCompact  = "zram_allocator_compact"
	CapZRAMSameFilled        = "zram_same_filled"
	CapZRAMCapacityPressure  = "zram_capacity_pressure"
	CapZRAMCompressionCost   = "zram_compression_cost"
	CapZRAMAdaptiveRecomp    = "zram_adaptive_recompress"
	CapAdaptiveInterval      = "adaptive_interval"
	CapBenefitAnalysis       = "benefit_analysis"
	CapHotspotDetection      = "hotspot_detection"
	CapWorkloadAware         = "workload_aware"
	CapUsageTrend            = "usage_trend"
	CapAutoBackoff           = "auto_backoff"
	CapOptBudget             = "optimization_budget"
	CapAdaptiveReclaimBatch  = "adaptive_reclaim_batch"
	CapEfficiencyScore       = "efficiency_score"
	CapAutoPolicyTuning      = "auto_policy_tuning"
)

// AllAdvancedCapabilityIDs is the ordered list of V2 capabilities.
var AllAdvancedCapabilityIDs = []string{
	CapKSM, CapDAMONMonitor, CapDAMONReclaim, CapMGLRU, CapTHP,
	CapFragmentation, CapNUMAMemory, CapAdaptiveSwappiness, CapRefaultAnalysis, CapAllocatorRelease,
	CapAdaptiveCPUWeight, CapCPUCacheLocality, CapSMTAware, CapNUMACPU, CapContextSwitch,
	CapRunQueue, CapCPUWakeup, CapCPUTimer, CapCPUFreq, CapCPUInterrupt,
	CapZRAMMultiComp, CapZRAMRecompress, CapZRAMAdaptivePolicy, CapZRAMIdleTracking, CapZRAMHugePageAnalysis,
	CapZRAMAllocatorCompact, CapZRAMSameFilled, CapZRAMCapacityPressure, CapZRAMCompressionCost, CapZRAMAdaptiveRecomp,
	CapAdaptiveInterval, CapBenefitAnalysis, CapHotspotDetection, CapWorkloadAware, CapUsageTrend,
	CapAutoBackoff, CapOptBudget, CapAdaptiveReclaimBatch, CapEfficiencyScore, CapAutoPolicyTuning,
}

// ModeCustom allows fully admin-defined thresholds.
const ModeCustom = "custom"

// Workload profiles for workload-aware optimization (config labels only).
const (
	WorkloadGeneral    = "general"
	WorkloadWeb        = "web"
	WorkloadDatabase   = "database"
	WorkloadMemIntensive = "memory_intensive"
	WorkloadCPUIntensive = "cpu_intensive"
	WorkloadLowLatency   = "low_latency"
	WorkloadMaxDensity   = "max_density"
)

// AdvancedCapConfig is per-capability enablement and knobs.
type AdvancedCapConfig struct {
	Enabled bool               `json:"enabled"`
	Mode    string             `json:"mode,omitempty"` // auto|monitor_only|disabled
	Params  map[string]float64 `json:"params,omitempty"`
}

// AdvancedConfig holds Advanced Optimization V2 policy.
type AdvancedConfig struct {
	Enabled              bool                         `json:"enabled"`
	WorkloadProfile      string                       `json:"workload_profile"`
	AllowHostWideChanges bool                         `json:"allow_host_wide_changes"`
	AllowKSM             bool                         `json:"allow_ksm"`
	AllowKSMCrossTenant  bool                         `json:"allow_ksm_cross_tenant"` // always false by default; ignored if true without AllowKSM
	AllowDAMONReclaim    bool                         `json:"allow_damon_reclaim"`
	AllowTHPHost         bool                         `json:"allow_thp_host"`
	AllowSwappinessHost  bool                         `json:"allow_swappiness_host"`
	AllowCompaction      bool                         `json:"allow_compaction"`
	AllowIRQAffinity     bool                         `json:"allow_irq_affinity"`
	AllowCPUFreq         bool                         `json:"allow_cpufreq"`
	AllowZRAMRecompress  bool                         `json:"allow_zram_recompress"`
	TrustedVPS           []string                     `json:"trusted_vps"` // KSM/authorized hooks only
	MaxOptimizerCPUPct   float64                      `json:"max_optimizer_cpu_pct"`
	MaxOptimizerRSSMB    int64                        `json:"max_optimizer_rss_mb"`
	MaxScanPages         int64                        `json:"max_scan_pages"`
	MinBenefitMB         int64                        `json:"min_benefit_mb"`
	SwappinessMin        int                          `json:"swappiness_min"`
	SwappinessMax        int                          `json:"swappiness_max"`
	Capabilities         map[string]AdvancedCapConfig `json:"capabilities"`
}

// DefaultAdvanced returns safe Advanced V2 defaults.
func DefaultAdvanced() AdvancedConfig {
	caps := map[string]AdvancedCapConfig{}
	for _, id := range AllAdvancedCapabilityIDs {
		cfg := AdvancedCapConfig{Enabled: true, Mode: "auto"}
		switch id {
		case CapKSM, CapDAMONReclaim, CapTHP, CapAdaptiveSwappiness, CapCPUFreq, CapCPUInterrupt:
			cfg.Enabled = false
			cfg.Mode = "disabled"
		case CapDAMONMonitor, CapMGLRU, CapFragmentation, CapAllocatorRelease,
			CapCPUCacheLocality, CapContextSwitch, CapRunQueue, CapCPUWakeup, CapCPUTimer,
			CapZRAMHugePageAnalysis, CapZRAMSameFilled, CapZRAMCompressionCost:
			cfg.Mode = "monitor_only"
		case CapRefaultAnalysis, CapAdaptiveCPUWeight, CapSMTAware, CapNUMACPU, CapNUMAMemory,
			CapZRAMAdaptivePolicy, CapZRAMCapacityPressure, CapAdaptiveInterval, CapBenefitAnalysis,
			CapHotspotDetection, CapWorkloadAware, CapUsageTrend, CapAutoBackoff, CapOptBudget,
			CapAdaptiveReclaimBatch, CapEfficiencyScore, CapAutoPolicyTuning,
			CapZRAMMultiComp, CapZRAMIdleTracking, CapZRAMAllocatorCompact, CapZRAMAdaptiveRecomp, CapZRAMRecompress:
			cfg.Enabled = true
			cfg.Mode = "auto"
		}
		caps[id] = cfg
	}
	return AdvancedConfig{
		Enabled:              true,
		WorkloadProfile:      WorkloadGeneral,
		AllowHostWideChanges: false,
		AllowKSM:             false,
		AllowKSMCrossTenant:  false,
		AllowDAMONReclaim:    false,
		AllowTHPHost:         false,
		AllowSwappinessHost:  false,
		AllowCompaction:      false,
		AllowIRQAffinity:     false,
		AllowCPUFreq:         false,
		AllowZRAMRecompress:  false,
		TrustedVPS:           nil,
		MaxOptimizerCPUPct:   5,
		MaxOptimizerRSSMB:    128,
		MaxScanPages:         1024,
		MinBenefitMB:         16,
		SwappinessMin:        10,
		SwappinessMax:        60,
		Capabilities:         caps,
	}
}

// CapabilityReport is one capability's runtime status for the dashboard.
type CapabilityReport struct {
	ID            string  `json:"id"`
	Name          string  `json:"name"`
	Status        string  `json:"status"`
	KernelSupport bool    `json:"kernel_support"`
	LastRunUnix   int64   `json:"last_run_unix,omitempty"`
	LastResult    string  `json:"last_result,omitempty"`
	FailureReason string  `json:"failure_reason,omitempty"`
	OverheadMs    float64 `json:"overhead_ms,omitempty"`
	SavingsBytes  uint64  `json:"savings_bytes,omitempty"`
	Measured      bool    `json:"measured"` // false => estimated
}

// AdvancedTelemetry is heartbeat/dashboard aggregate for V2.
type AdvancedTelemetry struct {
	Enabled            bool               `json:"enabled"`
	WorkloadProfile    string             `json:"workload_profile"`
	EfficiencyScore    float64            `json:"efficiency_score"`
	EfficiencyMethod   string             `json:"efficiency_methodology"`
	PhysicalRAMSaved   uint64             `json:"physical_ram_saved"`
	CPUOverheadMs      float64            `json:"cpu_overhead_ms"`
	KSMPagesSharing    uint64             `json:"ksm_pages_sharing,omitempty"`
	KSMPagesShared     uint64             `json:"ksm_pages_shared,omitempty"`
	RefaultRate        float64            `json:"refault_rate"`
	FragmentationIndex float64            `json:"fragmentation_index"`
	NUMANodes          int                `json:"numa_nodes"`
	SMTActive          bool               `json:"smt_active"`
	MGLRU              bool               `json:"mglru"`
	DAMON              bool               `json:"damon"`
	ZRAMRecompSaved    uint64             `json:"zram_recompress_saved"`
	ZRAMAllocatorUsed  uint64             `json:"zram_allocator_used"`
	Capabilities       []CapabilityReport `json:"capabilities"`
	SupportedCount     int                `json:"supported_count"`
	EnabledCount       int                `json:"enabled_count"`
	UnsupportedCount   int                `json:"unsupported_count"`
	MonitorOnlyCount   int                `json:"monitor_only_count"`
}
