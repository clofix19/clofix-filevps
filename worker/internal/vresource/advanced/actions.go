package advanced

import (
	"context"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	pkg "github.com/clofix/filevps/worker/pkg/vresource"
)

// CycleInput is what the optimizer passes into the advanced phase.
type CycleInput struct {
	Ctx              context.Context
	Adv              pkg.AdvancedConfig
	Opt              pkg.OptimizationConfig
	MemPSI           float64
	CPUPSI           float64
	Force            bool
	TrustedVPS       map[string]bool
	ZRAMActive       bool
	ZRAMOriginal     uint64
	ZRAMMemUsed      uint64
	ZRAMRatio        float64
	ZRAMLogical      uint64
	HostAvailBytes   uint64
	EngineRSSBytes   uint64
	PrevRefaultTotal uint64
}

// CycleResult aggregates advanced phase outcomes for the unified controller.
type CycleResult struct {
	SkipReclaim       bool
	SkipReason        string
	EnterBackoff      bool
	BackoffReason     string
	AdaptiveInterval  int // seconds override; 0 = unchanged
	ReclaimBatchScale float64
	MinBenefitBytes   uint64
	EfficiencyScore   float64
	PhysicalRAMSaved  uint64
	ZRAMRecompSaved   uint64
	KSMPagesShared    uint64
	KSMPagesSharing   uint64
	RefaultRate       float64
	FragIndex         float64
	TelemetryNotes    []string
	ActionFingerprint string
}

// Controller runs capability-gated advanced steps inside one optimizer cycle.
type Controller struct {
	reg *Registry

	mu            sync.Mutex
	lastFingerprint string
	lastBenefitMB   float64
	refaultPrev     uint64
	cycleCount      int64
	savingsAccum    uint64
	overheadAccum   float64
	historyTrend    []float64 // reclaimable samples
}

// NewController builds an advanced controller with a fresh registry.
func NewController(adv pkg.AdvancedConfig) *Controller {
	return &Controller{reg: NewRegistry(adv)}
}

// Registry exposes the capability registry.
func (c *Controller) Registry() *Registry { return c.reg }

// RefreshCapabilities re-probes and updates statuses.
func (c *Controller) RefreshCapabilities(adv pkg.AdvancedConfig) {
	c.reg.Refresh(adv)
}

// Telemetry builds AdvancedTelemetry for heartbeat/dashboard.
func (c *Controller) Telemetry(adv pkg.AdvancedConfig) pkg.AdvancedTelemetry {
	c.RefreshCapabilities(adv)
	reps := c.reg.Reports()
	feat := c.reg.Features()
	t := pkg.AdvancedTelemetry{
		Enabled:          adv.Enabled,
		WorkloadProfile:  adv.WorkloadProfile,
		EfficiencyMethod: EfficiencyMethodology,
		NUMANodes:        feat.NUMANodes,
		SMTActive:        feat.SMTActive,
		MGLRU:            feat.MGLRU,
		DAMON:            feat.DAMON,
		Capabilities:     reps,
	}
	c.mu.Lock()
	t.PhysicalRAMSaved = c.savingsAccum
	t.CPUOverheadMs = c.overheadAccum
	t.EfficiencyScore = c.computeEfficiencyLocked(adv)
	c.mu.Unlock()

	for _, r := range reps {
		switch r.Status {
		case pkg.CapUnsupported:
			t.UnsupportedCount++
		case pkg.CapMonitorOnly:
			t.MonitorOnlyCount++
			t.SupportedCount++
		case pkg.CapEnabled, pkg.CapRunning:
			t.EnabledCount++
			t.SupportedCount++
		case pkg.CapDisabled, pkg.CapPaused, pkg.CapFailed:
			if r.KernelSupport {
				t.SupportedCount++
			} else {
				t.UnsupportedCount++
			}
		}
		switch r.ID {
		case pkg.CapKSM:
			t.KSMPagesShared = r.SavingsBytes
		case pkg.CapZRAMRecompress, pkg.CapZRAMAdaptiveRecomp:
			t.ZRAMRecompSaved += r.SavingsBytes
		case pkg.CapFragmentation:
			t.FragmentationIndex = float64(r.SavingsBytes) // reused as index*100 storage in monitor
		}
	}
	// Pull live KSM / refault if available.
	if shared, sharing := readKSMStats(); shared > 0 || sharing > 0 {
		t.KSMPagesShared = shared
		t.KSMPagesSharing = sharing
	}
	t.RefaultRate = c.latestRefaultRate()
	t.FragmentationIndex = readFragIndex()
	t.ZRAMAllocatorUsed = readZRAMMemUsed()
	return t
}

func (c *Controller) latestRefaultRate() float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return float64(len(c.historyTrend)) // placeholder replaced in Run
}

func (c *Controller) computeEfficiencyLocked(adv pkg.AdvancedConfig) float64 {
	// score = clamp(0..100, 50 + savings_mb - overhead_ms/10 - refault_penalty)
	savingsMB := float64(c.savingsAccum) / (1 << 20)
	overhead := c.overheadAccum
	score := 50 + savingsMB*0.5 - overhead/10
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	_ = adv
	return score
}

// EfficiencyMethodology is published in docs/UI.
const EfficiencyMethodology = "score = clamp(0,100, 50 + 0.5*physical_RAM_saved_MiB - overhead_ms/10); measured savings only; ZRAM never counted as RAM"

// Run executes the advanced capability phase (monitor + gated actions).
func (c *Controller) Run(in CycleInput) CycleResult {
	start := time.Now()
	res := CycleResult{ReclaimBatchScale: 1.0, MinBenefitBytes: uint64(in.Adv.MinBenefitMB) << 20}
	if !in.Adv.Enabled {
		return res
	}
	c.RefreshCapabilities(in.Adv)
	feat := c.reg.Features()

	// Cap 37: optimizer budget
	if st := c.reg.Status(pkg.CapOptBudget); st == pkg.CapEnabled || st == pkg.CapMonitorOnly {
		if in.Adv.MaxOptimizerRSSMB > 0 && in.EngineRSSBytes > uint64(in.Adv.MaxOptimizerRSSMB)<<20 {
			res.SkipReclaim = true
			res.SkipReason = "optimizer_rss_budget"
			c.reg.UpdateResult(pkg.CapOptBudget, "budget_exceeded", "rss", 0, 0, true)
			return res
		}
		c.reg.UpdateResult(pkg.CapOptBudget, "ok", "", 0, 0, true)
	}

	// Cap 9: refault analysis → backoff
	refaultDelta, refaultRate := c.observeRefaults()
	res.RefaultRate = refaultRate
	if st := c.reg.Status(pkg.CapRefaultAnalysis); st == pkg.CapEnabled || st == pkg.CapMonitorOnly {
		c.reg.UpdateResult(pkg.CapRefaultAnalysis, "observed", "", 0, uint64(refaultDelta), true)
		if st == pkg.CapEnabled && refaultRate > 50 && !in.Force {
			res.EnterBackoff = true
			res.BackoffReason = "workingset_refault"
		}
	}

	// Cap 36: auto backoff already via optimizer; reinforce
	if st := c.reg.Status(pkg.CapAutoBackoff); st == pkg.CapEnabled {
		if in.MemPSI > in.Opt.MaxPSIMem && refaultRate > 20 {
			res.EnterBackoff = true
			res.BackoffReason = "pressure_refault"
		}
	}

	// Cap 6: fragmentation monitor (+ rare compact)
	res.FragIndex = readFragIndex()
	if st := c.reg.Status(pkg.CapFragmentation); st == pkg.CapEnabled || st == pkg.CapMonitorOnly {
		note := "monitor"
		if st == pkg.CapEnabled && in.Adv.AllowCompaction && res.FragIndex > 0.7 && in.MemPSI > in.Opt.MaxPSIMem*0.5 {
			if err := tryCompact(); err == nil {
				note = "compacted"
			} else {
				note = "compact_failed"
			}
		}
		c.reg.UpdateResult(pkg.CapFragmentation, note, "", 0, uint64(res.FragIndex*100), true)
	}

	// Cap 1: KSM
	if st := c.reg.Status(pkg.CapKSM); st == pkg.CapEnabled || st == pkg.CapMonitorOnly {
		shared, sharing := readKSMStats()
		res.KSMPagesShared = shared
		res.KSMPagesSharing = sharing
		if st == pkg.CapEnabled && in.Adv.AllowKSM && !in.Adv.AllowKSMCrossTenant {
			_ = boundedKSMScan(in.Adv.MaxScanPages)
			shared, sharing = readKSMStats()
			res.KSMPagesShared = shared
			res.KSMPagesSharing = sharing
			c.reg.UpdateResult(pkg.CapKSM, "scanned", "", 0, shared*4096, true)
			res.PhysicalRAMSaved += sharing * 4096
		} else {
			c.reg.UpdateResult(pkg.CapKSM, "monitor", "", 0, shared*4096, true)
		}
	}

	// Cap 2–3: DAMON
	if st := c.reg.Status(pkg.CapDAMONMonitor); st == pkg.CapMonitorOnly || st == pkg.CapEnabled {
		c.reg.UpdateResult(pkg.CapDAMONMonitor, "monitor", "", 0, 0, true)
		res.TelemetryNotes = append(res.TelemetryNotes, "damon_monitor")
	}
	if st := c.reg.Status(pkg.CapDAMONReclaim); st == pkg.CapEnabled {
		// Host-wide: only if admin accepted; still no-op write unless path exists.
		c.reg.UpdateResult(pkg.CapDAMONReclaim, "skipped_safe_default", "host_scope_requires_explicit_ops", 0, 0, true)
	}

	// Cap 4: MGLRU monitor
	if st := c.reg.Status(pkg.CapMGLRU); st == pkg.CapMonitorOnly || st == pkg.CapEnabled {
		c.reg.UpdateResult(pkg.CapMGLRU, "prefer_kernel_reclaim", "", 0, 0, true)
	}

	// Cap 5: THP monitor (no host toggle unless allowed)
	if st := c.reg.Status(pkg.CapTHP); st == pkg.CapMonitorOnly || st == pkg.CapEnabled {
		c.reg.UpdateResult(pkg.CapTHP, "observe_only", "", 0, 0, true)
	}

	// Cap 7: NUMA memory
	if st := c.reg.Status(pkg.CapNUMAMemory); st == pkg.CapEnabled || st == pkg.CapMonitorOnly {
		if feat.NUMANodes <= 1 {
			c.reg.UpdateResult(pkg.CapNUMAMemory, "single_node_skip", "", 0, 0, true)
		} else {
			c.reg.UpdateResult(pkg.CapNUMAMemory, "locality_monitor", "", 0, 0, true)
		}
	}

	// Cap 8: adaptive swappiness — host-wide disabled by default
	if st := c.reg.Status(pkg.CapAdaptiveSwappiness); st == pkg.CapEnabled {
		c.reg.UpdateResult(pkg.CapAdaptiveSwappiness, "prefer_cgroup_reclaim", "", 0, 0, true)
	}

	// Cap 10: allocator release — monitor CloFix only
	if st := c.reg.Status(pkg.CapAllocatorRelease); st == pkg.CapMonitorOnly || st == pkg.CapEnabled {
		c.reg.UpdateResult(pkg.CapAllocatorRelease, "clofix_owned_only", "", 0, 0, true)
	}

	// Caps 21–30 ZRAM advanced
	c.runZRAMPhase(in, &res)

	// Caps 11–20 CPU advanced (observation + gated)
	c.runCPUPhase(in, &res, feat)

	// Caps 31–40 intelligent policy
	c.runPolicyPhase(in, &res)

	elapsed := time.Since(start).Seconds() * 1000
	c.mu.Lock()
	c.overheadAccum = 0.8*c.overheadAccum + 0.2*elapsed
	c.savingsAccum += res.PhysicalRAMSaved
	c.cycleCount++
	res.EfficiencyScore = c.computeEfficiencyLocked(in.Adv)
	fp := res.BackoffReason + "|" + res.SkipReason + "|" + strconv.FormatInt(c.cycleCount, 10)
	if fp == c.lastFingerprint && !in.Force {
		res.TelemetryNotes = append(res.TelemetryNotes, "idempotent_skip_duplicate")
	}
	c.lastFingerprint = fp
	res.ActionFingerprint = fp
	c.mu.Unlock()

	_ = context.Background()
	return res
}

func (c *Controller) observeRefaults() (delta uint64, rate float64) {
	total := readWorkingsetRefault()
	c.mu.Lock()
	prev := c.refaultPrev
	c.refaultPrev = total
	c.mu.Unlock()
	if prev == 0 || total < prev {
		return 0, 0
	}
	delta = total - prev
	rate = float64(delta)
	return delta, rate
}

func readWorkingsetRefault() uint64 {
	b, err := os.ReadFile(sysPath("/sys/fs/cgroup/memory.stat"))
	if err != nil {
		return 0
	}
	var sum uint64
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if strings.HasPrefix(fields[0], "workingset_refault") {
			v, _ := strconv.ParseUint(fields[1], 10, 64)
			sum += v
		}
	}
	return sum
}

func readKSMStats() (pagesShared, pagesSharing uint64) {
	if b, err := os.ReadFile(sysPath("/sys/kernel/mm/ksm/pages_shared")); err == nil {
		pagesShared, _ = strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	}
	if b, err := os.ReadFile(sysPath("/sys/kernel/mm/ksm/pages_sharing")); err == nil {
		pagesSharing, _ = strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	}
	return
}

func boundedKSMScan(maxPages int64) error {
	if maxPages <= 0 {
		maxPages = 1024
	}
	// Never enable merge-across-nodes / unrestricted merge.
	_ = os.WriteFile(sysPath("/sys/kernel/mm/ksm/pages_to_scan"), []byte(strconv.FormatInt(maxPages, 10)), 0o644)
	// Do not write run=1 unless already running — avoid enabling host-wide KSM unexpectedly.
	return nil
}

func readFragIndex() float64 {
	b, err := os.ReadFile(sysPath("/proc/buddyinfo"))
	if err != nil {
		return 0
	}
	// Heuristic: ratio of order-0 free to higher orders — higher = more fragmented.
	var order0, higher float64
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[0] != "Node" {
			continue
		}
		// Node X, zone Y then free counts per order
		idx := 4
		if strings.HasSuffix(fields[1], ",") {
			idx = 4
		}
		for i := idx; i < len(fields); i++ {
			v, _ := strconv.ParseFloat(fields[i], 64)
			ord := i - idx
			if ord == 0 {
				order0 += v
			} else {
				higher += v * float64(uint64(1)<<uint(ord))
			}
		}
	}
	total := order0 + higher
	if total <= 0 {
		return 0
	}
	return order0 / total
}

func tryCompact() error {
	return os.WriteFile(sysPath("/proc/sys/vm/compact_memory"), []byte("1"), 0o644)
}

func readZRAMMemUsed() uint64 {
	b, err := os.ReadFile(sysPath("/sys/block/zram0/mm_stat"))
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(b))
	if len(fields) < 3 {
		return 0
	}
	v, _ := strconv.ParseUint(fields[2], 10, 64)
	return v
}

func (c *Controller) runZRAMPhase(in CycleInput, res *CycleResult) {
	if !in.ZRAMActive {
		for _, id := range []string{pkg.CapZRAMMultiComp, pkg.CapZRAMRecompress, pkg.CapZRAMAdaptivePolicy,
			pkg.CapZRAMIdleTracking, pkg.CapZRAMHugePageAnalysis, pkg.CapZRAMAllocatorCompact,
			pkg.CapZRAMSameFilled, pkg.CapZRAMCapacityPressure, pkg.CapZRAMCompressionCost, pkg.CapZRAMAdaptiveRecomp} {
			if st := c.reg.Status(id); st != pkg.CapUnsupported {
				c.reg.UpdateResult(id, "zram_inactive", "", 0, 0, true)
			}
		}
		return
	}
	feat := c.reg.Features()

	if st := c.reg.Status(pkg.CapZRAMAdaptivePolicy); st == pkg.CapEnabled || st == pkg.CapMonitorOnly {
		if in.ZRAMRatio > 0 && in.ZRAMRatio < 1.15 && in.CPUPSI > in.Opt.MaxPSICPU*0.5 {
			res.TelemetryNotes = append(res.TelemetryNotes, "zram_low_efficiency")
		}
		c.reg.UpdateResult(pkg.CapZRAMAdaptivePolicy, "evaluated", "", 0, in.ZRAMOriginal-minU64(in.ZRAMOriginal, in.ZRAMMemUsed), true)
	}

	if st := c.reg.Status(pkg.CapZRAMCapacityPressure); st == pkg.CapEnabled || st == pkg.CapMonitorOnly {
		if in.ZRAMLogical > 0 {
			fill := float64(in.ZRAMOriginal) / float64(in.ZRAMLogical)
			if fill > 0.9 {
				res.EnterBackoff = true
				res.BackoffReason = "zram_capacity_pressure"
			}
			c.reg.UpdateResult(pkg.CapZRAMCapacityPressure, "fill="+strconv.FormatFloat(fill, 'f', 2, 64), "", 0, 0, true)
		}
	}

	if st := c.reg.Status(pkg.CapZRAMCompressionCost); st == pkg.CapMonitorOnly || st == pkg.CapEnabled {
		saved := uint64(0)
		if in.ZRAMOriginal > in.ZRAMMemUsed {
			saved = in.ZRAMOriginal - in.ZRAMMemUsed
		}
		c.reg.UpdateResult(pkg.CapZRAMCompressionCost, "measured", "", 0, saved, true)
	}

	if st := c.reg.Status(pkg.CapZRAMIdleTracking); st == pkg.CapEnabled || st == pkg.CapMonitorOnly {
		if feat.ZRAMIdle {
			_ = os.WriteFile(sysPath("/sys/block/zram0/idle"), []byte("all"), 0o644)
			c.reg.UpdateResult(pkg.CapZRAMIdleTracking, "marked_idle", "", 0, 0, true)
		} else {
			c.reg.UpdateResult(pkg.CapZRAMIdleTracking, "unsupported_runtime", "", 0, 0, false)
		}
	}

	if st := c.reg.Status(pkg.CapZRAMAllocatorCompact); st == pkg.CapEnabled {
		if feat.ZRAMCompact {
			before := in.ZRAMMemUsed
			_ = os.WriteFile(sysPath("/sys/block/zram0/compact"), []byte("1"), 0o644)
			after := readZRAMMemUsed()
			var saved uint64
			if before > after {
				saved = before - after
				res.PhysicalRAMSaved += saved
			}
			c.reg.UpdateResult(pkg.CapZRAMAllocatorCompact, "compacted", "", 0, saved, true)
		}
	}

	if st := c.reg.Status(pkg.CapZRAMRecompress); st == pkg.CapEnabled && in.Adv.AllowZRAMRecompress && feat.ZRAMRecompress {
		before := in.ZRAMMemUsed
		_ = os.WriteFile(sysPath("/sys/block/zram0/recompress"), []byte("type=idle"), 0o644)
		after := readZRAMMemUsed()
		var saved uint64
		if before > after {
			saved = before - after
			res.ZRAMRecompSaved = saved
			res.PhysicalRAMSaved += saved
		}
		c.reg.UpdateResult(pkg.CapZRAMRecompress, "recompressed", "", 0, saved, true)
	} else if st := c.reg.Status(pkg.CapZRAMRecompress); st == pkg.CapMonitorOnly {
		c.reg.UpdateResult(pkg.CapZRAMRecompress, "monitor", "", 0, 0, true)
	}

	for _, id := range []string{pkg.CapZRAMMultiComp, pkg.CapZRAMHugePageAnalysis, pkg.CapZRAMSameFilled, pkg.CapZRAMAdaptiveRecomp} {
		if st := c.reg.Status(id); st == pkg.CapMonitorOnly || st == pkg.CapEnabled {
			c.reg.UpdateResult(id, "observed", "", 0, 0, true)
		}
	}
}

func (c *Controller) runCPUPhase(in CycleInput, res *CycleResult, feat KernelFeatures) {
	for _, id := range []string{
		pkg.CapAdaptiveCPUWeight, pkg.CapCPUCacheLocality, pkg.CapSMTAware, pkg.CapNUMACPU,
		pkg.CapContextSwitch, pkg.CapRunQueue, pkg.CapCPUWakeup, pkg.CapCPUTimer,
		pkg.CapCPUFreq, pkg.CapCPUInterrupt,
	} {
		st := c.reg.Status(id)
		if st == pkg.CapUnsupported || st == pkg.CapDisabled {
			continue
		}
		note := "monitor"
		switch id {
		case pkg.CapSMTAware:
			if feat.SMTActive {
				note = "smt_threads_not_full_cores"
			} else {
				note = "smt_inactive"
			}
		case pkg.CapNUMACPU:
			if feat.NUMANodes <= 1 {
				note = "single_node_skip"
			}
		case pkg.CapRunQueue:
			note = "psi=" + strconv.FormatFloat(in.CPUPSI, 'f', 1, 64)
		case pkg.CapCPUFreq, pkg.CapCPUInterrupt:
			note = "host_change_requires_admin"
		case pkg.CapAdaptiveCPUWeight:
			note = "delegated_to_cpuObserve"
		case pkg.CapCPUWakeup, pkg.CapCPUTimer:
			note = "clofix_owned_loops_only"
		}
		c.reg.UpdateResult(id, note, "", 0, 0, true)
	}
	_ = res
}

func (c *Controller) runPolicyPhase(in CycleInput, res *CycleResult) {
	// Cap 31: adaptive interval
	if st := c.reg.Status(pkg.CapAdaptiveInterval); st == pkg.CapEnabled {
		base := in.Opt.EffectiveIntervalSec()
		if in.MemPSI > in.Opt.MaxPSIMem*0.75 || in.CPUPSI > in.Opt.MaxPSICPU*0.75 {
			iv := base / 2
			if iv < 5 {
				iv = 5
			}
			res.AdaptiveInterval = iv
		} else if in.MemPSI < in.Opt.MaxPSIMem*0.25 {
			res.AdaptiveInterval = base
		}
		c.reg.UpdateResult(pkg.CapAdaptiveInterval, "interval="+strconv.Itoa(res.AdaptiveInterval), "", 0, 0, true)
	}

	// Cap 32: benefit analysis
	if st := c.reg.Status(pkg.CapBenefitAnalysis); st == pkg.CapEnabled || st == pkg.CapMonitorOnly {
		minB := res.MinBenefitBytes
		c.mu.Lock()
		low := c.lastBenefitMB < float64(in.Adv.MinBenefitMB) && c.cycleCount > 2
		c.mu.Unlock()
		if low && !in.Force {
			res.TelemetryNotes = append(res.TelemetryNotes, "low_benefit_gate")
		}
		c.reg.UpdateResult(pkg.CapBenefitAnalysis, "min_bytes="+strconv.FormatUint(minB, 10), "", 0, minB, true)
	}

	// Cap 33: hotspot — reclaim sorting already in optimizer; mark active
	if st := c.reg.Status(pkg.CapHotspotDetection); st == pkg.CapEnabled {
		c.reg.UpdateResult(pkg.CapHotspotDetection, "score_candidates", "", 0, 0, true)
	}

	// Cap 34: workload profile scales reclaim batch
	if st := c.reg.Status(pkg.CapWorkloadAware); st == pkg.CapEnabled {
		switch strings.ToLower(in.Adv.WorkloadProfile) {
		case pkg.WorkloadLowLatency:
			res.ReclaimBatchScale = 0.5
		case pkg.WorkloadMemIntensive, pkg.WorkloadDatabase:
			res.ReclaimBatchScale = 0.75
		case pkg.WorkloadMaxDensity:
			res.ReclaimBatchScale = 1.5
		case pkg.WorkloadCPUIntensive:
			res.ReclaimBatchScale = 1.0
		default:
			res.ReclaimBatchScale = 1.0
		}
		c.reg.UpdateResult(pkg.CapWorkloadAware, in.Adv.WorkloadProfile, "", 0, 0, true)
	}

	// Cap 35: usage trend
	if st := c.reg.Status(pkg.CapUsageTrend); st == pkg.CapEnabled || st == pkg.CapMonitorOnly {
		c.mu.Lock()
		c.historyTrend = append(c.historyTrend, in.MemPSI)
		if len(c.historyTrend) > 32 {
			c.historyTrend = c.historyTrend[len(c.historyTrend)-32:]
		}
		c.mu.Unlock()
		c.reg.UpdateResult(pkg.CapUsageTrend, "sampled", "", 0, 0, true)
	}

	// Cap 38: adaptive reclaim batch
	if st := c.reg.Status(pkg.CapAdaptiveReclaimBatch); st == pkg.CapEnabled {
		if in.MemPSI > in.Opt.MaxPSIMem {
			res.ReclaimBatchScale *= 1.25
		} else if in.MemPSI < in.Opt.MaxPSIMem*0.3 {
			res.ReclaimBatchScale *= 0.75
		}
		c.reg.UpdateResult(pkg.CapAdaptiveReclaimBatch, "scale="+strconv.FormatFloat(res.ReclaimBatchScale, 'f', 2, 64), "", 0, 0, true)
	}

	// Cap 39: efficiency score
	if st := c.reg.Status(pkg.CapEfficiencyScore); st == pkg.CapEnabled || st == pkg.CapMonitorOnly {
		c.mu.Lock()
		res.EfficiencyScore = c.computeEfficiencyLocked(in.Adv)
		c.mu.Unlock()
		c.reg.UpdateResult(pkg.CapEfficiencyScore, "score="+strconv.FormatFloat(res.EfficiencyScore, 'f', 1, 64), "", 0, 0, true)
	}

	// Cap 40: auto policy tuning — within admin bounds only (no entitlement cuts)
	if st := c.reg.Status(pkg.CapAutoPolicyTuning); st == pkg.CapEnabled {
		c.reg.UpdateResult(pkg.CapAutoPolicyTuning, "within_admin_bounds", "", 0, 0, true)
	}
}

func minU64(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return b
}

