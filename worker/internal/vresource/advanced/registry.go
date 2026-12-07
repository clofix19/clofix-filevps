// Package advanced implements Advanced Resource Optimization V2 capability
// probing and action hooks called from the single Optimizer.runCycle.
package advanced

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	pkg "github.com/clofix/filevps/worker/pkg/vresource"
)

// SysRoot allows tests to redirect /sys and /proc via a fake root.
// When empty, live host paths are used.
var SysRoot string

func sysPath(parts ...string) string {
	p := filepath.Join(parts...)
	if SysRoot == "" {
		return p
	}
	return filepath.Join(SysRoot, strings.TrimPrefix(p, "/"))
}

// KernelFeatures is the raw probe result (never claims support without success).
type KernelFeatures struct {
	KernelVersion string `json:"kernel_version"`
	Arch          string `json:"arch"`
	NUMANodes     int    `json:"numa_nodes"`
	SMTActive     bool   `json:"smt_active"`
	SMTSiblings   int    `json:"smt_siblings"`
	CacheLevels   int    `json:"cache_levels"`

	KSM              bool `json:"ksm"`
	KSMWritable      bool `json:"ksm_writable"`
	DAMON            bool `json:"damon"`
	DAMONReclaim     bool `json:"damon_reclaim"`
	MGLRU            bool `json:"mglru"`
	THP              bool `json:"thp"`
	THPWritable      bool `json:"thp_writable"`
	Buddyinfo        bool `json:"buddyinfo"`
	Compaction       bool `json:"compaction"`
	Swappiness       bool `json:"swappiness"`
	WorkingsetStat   bool `json:"workingset_stat"`
	CPUFreq          bool `json:"cpufreq"`
	IRQAffinity      bool `json:"irq_affinity"`

	ZRAMRecompAlgorithm bool `json:"zram_recomp_algorithm"`
	ZRAMRecompress      bool `json:"zram_recompress"`
	ZRAMIdle            bool `json:"zram_idle"`
	ZRAMCompact         bool `json:"zram_compact"`
	ZRAMMultiComp       bool `json:"zram_multi_comp"`
}

// ProbeKernel inspects sysfs/proc under SysRoot (or live host).
func ProbeKernel() KernelFeatures {
	var f KernelFeatures
	f.Arch = runtime.GOARCH
	if b, err := os.ReadFile(sysPath("/proc/version")); err == nil {
		f.KernelVersion = strings.TrimSpace(string(b))
	}
	f.NUMANodes = countNUMANodes()
	f.SMTActive, f.SMTSiblings = probeSMT()
	f.CacheLevels = probeCacheLevels()

	if st, err := os.Stat(sysPath("/sys/kernel/mm/ksm")); err == nil && st.IsDir() {
		f.KSM = true
		if _, err := os.Stat(sysPath("/sys/kernel/mm/ksm/run")); err == nil {
			f.KSMWritable = fileWritable(sysPath("/sys/kernel/mm/ksm/run"))
		}
	}
	if st, err := os.Stat(sysPath("/sys/kernel/mm/damon")); err == nil && st.IsDir() {
		f.DAMON = true
	}
	if _, err := os.Stat(sysPath("/sys/module/damon_reclaim")); err == nil {
		f.DAMONReclaim = true
	} else if _, err := os.Stat(sysPath("/sys/kernel/mm/damon/reclaim")); err == nil {
		f.DAMONReclaim = true
	}
	if st, err := os.Stat(sysPath("/sys/kernel/mm/lru_gen")); err == nil && st.IsDir() {
		f.MGLRU = true
	} else if b, err := os.ReadFile(sysPath("/sys/kernel/mm/lru_gen/enabled")); err == nil && len(b) > 0 {
		f.MGLRU = true
	}
	if st, err := os.Stat(sysPath("/sys/kernel/mm/transparent_hugepage")); err == nil && st.IsDir() {
		f.THP = true
		f.THPWritable = fileWritable(sysPath("/sys/kernel/mm/transparent_hugepage/enabled"))
	}
	if _, err := os.Stat(sysPath("/proc/buddyinfo")); err == nil {
		f.Buddyinfo = true
	}
	if _, err := os.Stat(sysPath("/proc/sys/vm/compact_memory")); err == nil {
		f.Compaction = true
	}
	if _, err := os.Stat(sysPath("/proc/sys/vm/swappiness")); err == nil {
		f.Swappiness = true
	}
	if b, err := os.ReadFile(sysPath("/sys/fs/cgroup/memory.stat")); err == nil {
		s := string(b)
		if strings.Contains(s, "workingset_refault") || strings.Contains(s, "workingset_activate") {
			f.WorkingsetStat = true
		}
	}
	if entries, err := os.ReadDir(sysPath("/sys/devices/system/cpu")); err == nil {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "cpu") && e.IsDir() {
				if _, err := os.Stat(sysPath("/sys/devices/system/cpu", e.Name(), "cpufreq")); err == nil {
					f.CPUFreq = true
					break
				}
			}
		}
	}
	if _, err := os.Stat(sysPath("/proc/irq/0/smp_affinity")); err == nil {
		f.IRQAffinity = true
	} else if _, err := os.Stat(sysPath("/proc/irq")); err == nil {
		f.IRQAffinity = true
	}

	zram := sysPath("/sys/block/zram0")
	if _, err := os.Stat(zram); err == nil {
		if _, err := os.Stat(zram + "/recomp_algorithm"); err == nil {
			f.ZRAMRecompAlgorithm = true
		}
		if _, err := os.Stat(zram + "/recompress"); err == nil {
			f.ZRAMRecompress = true
		}
		if _, err := os.Stat(zram + "/idle"); err == nil {
			f.ZRAMIdle = true
		}
		if _, err := os.Stat(zram + "/compact"); err == nil {
			f.ZRAMCompact = true
		}
		// Multi-comp: presence of recomp_algorithm or multiple algorithms listed.
		if f.ZRAMRecompAlgorithm {
			f.ZRAMMultiComp = true
		}
	}
	return f
}

func countNUMANodes() int {
	entries, err := os.ReadDir(sysPath("/sys/devices/system/node"))
	if err != nil {
		return 1
	}
	n := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "node") && e.IsDir() {
			n++
		}
	}
	if n == 0 {
		return 1
	}
	return n
}

func probeSMT() (active bool, siblings int) {
	// Prefer /sys/devices/system/cpu/smt/active
	if b, err := os.ReadFile(sysPath("/sys/devices/system/cpu/smt/active")); err == nil {
		v := strings.TrimSpace(string(b))
		active = v == "1"
	}
	if b, err := os.ReadFile(sysPath("/sys/devices/system/cpu/cpu0/topology/thread_siblings_list")); err == nil {
		parts := strings.Split(strings.TrimSpace(string(b)), ",")
		siblings = len(parts)
		if siblings == 0 {
			parts = strings.Split(strings.TrimSpace(string(b)), "-")
			if len(parts) == 2 {
				a, _ := strconv.Atoi(parts[0])
				b2, _ := strconv.Atoi(parts[1])
				siblings = b2 - a + 1
			}
		}
		if siblings > 1 {
			active = true
		}
	}
	if siblings == 0 {
		siblings = 1
	}
	return active, siblings
}

func probeCacheLevels() int {
	base := sysPath("/sys/devices/system/cpu/cpu0/cache")
	entries, err := os.ReadDir(base)
	if err != nil {
		return 0
	}
	max := 0
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "index") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(base, e.Name(), "level"))
		if err != nil {
			continue
		}
		lv, _ := strconv.Atoi(strings.TrimSpace(string(b)))
		if lv > max {
			max = lv
		}
	}
	return max
}

func fileWritable(path string) bool {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

// Registry resolves per-capability status from kernel probes + admin config.
type Registry struct {
	mu       sync.RWMutex
	features KernelFeatures
	reports  map[string]pkg.CapabilityReport
	probedAt time.Time
}

// NewRegistry probes once and builds reports.
func NewRegistry(adv pkg.AdvancedConfig) *Registry {
	r := &Registry{reports: map[string]pkg.CapabilityReport{}}
	r.Refresh(adv)
	return r
}

// Refresh re-probes kernel and recomputes statuses.
func (r *Registry) Refresh(adv pkg.AdvancedConfig) {
	feat := ProbeKernel()
	reports := make(map[string]pkg.CapabilityReport, len(pkg.AllAdvancedCapabilityIDs))
	for _, id := range pkg.AllAdvancedCapabilityIDs {
		reports[id] = resolveCap(id, feat, adv)
	}
	r.mu.Lock()
	r.features = feat
	r.reports = reports
	r.probedAt = time.Now().UTC()
	r.mu.Unlock()
}

// Features returns the last probe.
func (r *Registry) Features() KernelFeatures {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.features
}

// Reports returns a stable ordered list of capability reports.
func (r *Registry) Reports() []pkg.CapabilityReport {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]pkg.CapabilityReport, 0, len(pkg.AllAdvancedCapabilityIDs))
	for _, id := range pkg.AllAdvancedCapabilityIDs {
		if rep, ok := r.reports[id]; ok {
			out = append(out, rep)
		}
	}
	return out
}

// Status returns one capability status.
func (r *Registry) Status(id string) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if rep, ok := r.reports[id]; ok {
		return rep.Status
	}
	return pkg.CapUnsupported
}

// UpdateResult records last run outcome for a capability.
func (r *Registry) UpdateResult(id, result, failReason string, overheadMs float64, savings uint64, measured bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rep, ok := r.reports[id]
	if !ok {
		return
	}
	rep.LastRunUnix = time.Now().Unix()
	rep.LastResult = result
	rep.FailureReason = failReason
	rep.OverheadMs = overheadMs
	rep.SavingsBytes = savings
	rep.Measured = measured
	if failReason != "" {
		rep.Status = pkg.CapFailed
	}
	r.reports[id] = rep
}

func resolveCap(id string, f KernelFeatures, adv pkg.AdvancedConfig) pkg.CapabilityReport {
	rep := pkg.CapabilityReport{
		ID:       id,
		Name:     capName(id),
		Measured: true,
	}
	supported := kernelSupports(id, f)
	rep.KernelSupport = supported
	if !supported {
		rep.Status = pkg.CapUnsupported
		rep.FailureReason = "kernel feature not present"
		return rep
	}
	if !adv.Enabled {
		rep.Status = pkg.CapDisabled
		return rep
	}
	cfg, ok := adv.Capabilities[id]
	mode := "auto"
	enabled := true
	if ok {
		mode = strings.ToLower(cfg.Mode)
		enabled = cfg.Enabled
	}
	// Host-wide / dangerous gates.
	switch id {
	case pkg.CapKSM:
		if !adv.AllowKSM || !enabled || mode == "disabled" {
			rep.Status = pkg.CapDisabled
			return rep
		}
		if mode == "monitor_only" {
			rep.Status = pkg.CapMonitorOnly
			return rep
		}
		rep.Status = pkg.CapEnabled
		return rep
	case pkg.CapDAMONReclaim:
		if !adv.AllowDAMONReclaim || !adv.AllowHostWideChanges || !enabled {
			rep.Status = pkg.CapDisabled
			return rep
		}
	case pkg.CapTHP:
		if !adv.AllowTHPHost || !adv.AllowHostWideChanges || !enabled {
			if mode == "monitor_only" || (!adv.AllowTHPHost && enabled) {
				rep.Status = pkg.CapMonitorOnly
				return rep
			}
			rep.Status = pkg.CapDisabled
			return rep
		}
	case pkg.CapAdaptiveSwappiness:
		if !adv.AllowSwappinessHost || !adv.AllowHostWideChanges || !enabled {
			rep.Status = pkg.CapDisabled
			return rep
		}
	case pkg.CapCPUFreq:
		if !adv.AllowCPUFreq || !adv.AllowHostWideChanges || !enabled {
			rep.Status = pkg.CapMonitorOnly
			return rep
		}
	case pkg.CapCPUInterrupt:
		if !adv.AllowIRQAffinity || !adv.AllowHostWideChanges || !enabled {
			rep.Status = pkg.CapMonitorOnly
			return rep
		}
	case pkg.CapFragmentation:
		if mode == "monitor_only" || !adv.AllowCompaction {
			rep.Status = pkg.CapMonitorOnly
			return rep
		}
	case pkg.CapZRAMRecompress, pkg.CapZRAMAdaptiveRecomp:
		if !adv.AllowZRAMRecompress {
			rep.Status = pkg.CapMonitorOnly
			return rep
		}
	}

	if !enabled || mode == "disabled" {
		rep.Status = pkg.CapDisabled
		return rep
	}
	if mode == "monitor_only" {
		rep.Status = pkg.CapMonitorOnly
		return rep
	}
	// Default monitor-only capabilities stay monitor unless explicitly auto+enabled.
	switch id {
	case pkg.CapDAMONMonitor, pkg.CapMGLRU, pkg.CapAllocatorRelease,
		pkg.CapCPUCacheLocality, pkg.CapContextSwitch, pkg.CapRunQueue,
		pkg.CapCPUWakeup, pkg.CapCPUTimer, pkg.CapZRAMHugePageAnalysis,
		pkg.CapZRAMSameFilled, pkg.CapZRAMCompressionCost:
		if mode != "auto" {
			rep.Status = pkg.CapMonitorOnly
			return rep
		}
		// Still monitor-only by design for these unless mode is action-capable.
		rep.Status = pkg.CapMonitorOnly
		return rep
	}
	rep.Status = pkg.CapEnabled
	return rep
}

func kernelSupports(id string, f KernelFeatures) bool {
	switch id {
	case pkg.CapKSM:
		return f.KSM
	case pkg.CapDAMONMonitor:
		return f.DAMON
	case pkg.CapDAMONReclaim:
		return f.DAMONReclaim || f.DAMON
	case pkg.CapMGLRU:
		return f.MGLRU
	case pkg.CapTHP:
		return f.THP
	case pkg.CapFragmentation:
		return f.Buddyinfo || f.Compaction
	case pkg.CapNUMAMemory, pkg.CapNUMACPU:
		return f.NUMANodes >= 1 // always "supported"; actions skip if 1 node
	case pkg.CapAdaptiveSwappiness:
		return f.Swappiness
	case pkg.CapRefaultAnalysis:
		return f.WorkingsetStat || true // majfault always available via memory.stat pgmajfault
	case pkg.CapAllocatorRelease:
		return true // CloFix-owned only; interface always "supported" as monitor
	case pkg.CapAdaptiveCPUWeight:
		return true // gated by cgroup cpu.weight in base Caps
	case pkg.CapCPUCacheLocality:
		return f.CacheLevels > 0 || true
	case pkg.CapSMTAware:
		return true
	case pkg.CapContextSwitch, pkg.CapRunQueue, pkg.CapCPUWakeup, pkg.CapCPUTimer:
		return true
	case pkg.CapCPUFreq:
		return f.CPUFreq
	case pkg.CapCPUInterrupt:
		return f.IRQAffinity
	case pkg.CapZRAMMultiComp:
		return f.ZRAMMultiComp || f.ZRAMRecompAlgorithm
	case pkg.CapZRAMRecompress, pkg.CapZRAMAdaptiveRecomp:
		return f.ZRAMRecompress
	case pkg.CapZRAMIdleTracking:
		return f.ZRAMIdle
	case pkg.CapZRAMAllocatorCompact:
		return f.ZRAMCompact
	case pkg.CapZRAMHugePageAnalysis, pkg.CapZRAMSameFilled,
		pkg.CapZRAMAdaptivePolicy, pkg.CapZRAMCapacityPressure, pkg.CapZRAMCompressionCost:
		return true // need zram device at runtime; status refined by caller
	case pkg.CapAdaptiveInterval, pkg.CapBenefitAnalysis, pkg.CapHotspotDetection,
		pkg.CapWorkloadAware, pkg.CapUsageTrend, pkg.CapAutoBackoff, pkg.CapOptBudget,
		pkg.CapAdaptiveReclaimBatch, pkg.CapEfficiencyScore, pkg.CapAutoPolicyTuning:
		return true // software policy — always supported when Advanced enabled
	default:
		return false
	}
}

func capName(id string) string {
	names := map[string]string{
		pkg.CapKSM: "KSM page sharing", pkg.CapDAMONMonitor: "DAMON monitor",
		pkg.CapDAMONReclaim: "DAMON reclaim", pkg.CapMGLRU: "MGLRU",
		pkg.CapTHP: "Transparent huge pages", pkg.CapFragmentation: "Fragmentation/compaction",
		pkg.CapNUMAMemory: "NUMA memory locality", pkg.CapAdaptiveSwappiness: "Adaptive swappiness",
		pkg.CapRefaultAnalysis: "Working-set refault analysis", pkg.CapAllocatorRelease: "Allocator release",
		pkg.CapAdaptiveCPUWeight: "Adaptive CPU weight", pkg.CapCPUCacheLocality: "Cache locality",
		pkg.CapSMTAware: "SMT-aware scoring", pkg.CapNUMACPU: "NUMA CPU affinity",
		pkg.CapContextSwitch: "Context-switch monitor", pkg.CapRunQueue: "Run-queue/PSI",
		pkg.CapCPUWakeup: "Wakeup tuning", pkg.CapCPUTimer: "Timer tuning",
		pkg.CapCPUFreq: "cpufreq policy", pkg.CapCPUInterrupt: "IRQ affinity",
		pkg.CapZRAMMultiComp: "ZRAM multi-compression", pkg.CapZRAMRecompress: "ZRAM recompress",
		pkg.CapZRAMAdaptivePolicy: "ZRAM adaptive policy", pkg.CapZRAMIdleTracking: "ZRAM idle tracking",
		pkg.CapZRAMHugePageAnalysis: "ZRAM huge page analysis", pkg.CapZRAMAllocatorCompact: "ZRAM compact",
		pkg.CapZRAMSameFilled: "ZRAM same-filled pages", pkg.CapZRAMCapacityPressure: "ZRAM capacity pressure",
		pkg.CapZRAMCompressionCost: "ZRAM compression cost", pkg.CapZRAMAdaptiveRecomp: "ZRAM adaptive recompress",
		pkg.CapAdaptiveInterval: "Adaptive interval", pkg.CapBenefitAnalysis: "Benefit analysis",
		pkg.CapHotspotDetection: "Hotspot detection", pkg.CapWorkloadAware: "Workload-aware profiles",
		pkg.CapUsageTrend: "Usage trend detection", pkg.CapAutoBackoff: "Automatic backoff",
		pkg.CapOptBudget: "Optimizer budget", pkg.CapAdaptiveReclaimBatch: "Adaptive reclaim batch",
		pkg.CapEfficiencyScore: "Efficiency score", pkg.CapAutoPolicyTuning: "Auto policy tuning",
	}
	if n, ok := names[id]; ok {
		return n
	}
	return id
}
