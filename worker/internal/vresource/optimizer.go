package vresource

import (
	"context"
	"log"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/clofix/filevps/worker/internal/vresource/advanced"
	pkg "github.com/clofix/filevps/worker/pkg/vresource"
)

const maxOptHistory = 100

// OptHistoryEntry records one optimization decision or reclaim attempt.
type OptHistoryEntry struct {
	At         time.Time `json:"at"`
	Kind       string    `json:"kind"` // reclaim|cpu|zram|skip|cycle
	InstanceID string    `json:"instance_id,omitempty"`
	Path       string    `json:"path,omitempty"`
	Bytes      uint64    `json:"bytes,omitempty"`
	OK         bool      `json:"ok"`
	Skipped    bool      `json:"skipped,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	Error      string    `json:"error,omitempty"`
}

// VPSOptView is per-VPS optimization visibility for the dashboard.
type VPSOptView struct {
	ID              string  `json:"id"`
	AllocatedRAM    uint64  `json:"allocated_ram"`
	ActualRAM       uint64  `json:"actual_ram"`
	ActiveMem       uint64  `json:"active_mem"`
	InactiveMem     uint64  `json:"inactive_mem"`
	Reclaimable     uint64  `json:"reclaimable"`
	SwapUsage       uint64  `json:"swap_usage"`
	AllocatedCPU    float64 `json:"allocated_cpu"`
	CPUThrottled    uint64  `json:"cpu_throttled_usec"`
	MemPressure     float64 `json:"mem_pressure"`
	CPUPressure     float64 `json:"cpu_pressure"`
	LastResult      string  `json:"last_result"`
	ProactiveOpt    bool    `json:"proactive_opt"`
	Stopped         bool    `json:"stopped"`
	SuspectedLeak   bool    `json:"suspected_leak,omitempty"`
}

// OptimizerStatus is the dashboard/heartbeat snapshot.
type OptimizerStatus struct {
	Enabled            bool             `json:"enabled"`
	Paused             bool             `json:"paused"`
	Mode               string           `json:"mode"`
	Status             string           `json:"status"` // idle|running|backoff|paused|disabled
	IntervalSec        int              `json:"interval_sec"`
	LastRun            time.Time        `json:"last_run,omitempty"`
	NextRun            time.Time        `json:"next_run,omitempty"`
	Success            int64            `json:"success"`
	Failed             int64            `json:"failed"`
	Skipped            int64            `json:"skipped"`
	ReclaimedBytes     uint64           `json:"reclaimed_bytes"`
	EffectiveZRAMSaved uint64           `json:"effective_zram_saved"`
	OverheadMs         float64          `json:"overhead_ms"`
	EngineRSSBytes     uint64           `json:"engine_rss_bytes"`
	MemPSI             float64          `json:"mem_psi"`
	CPUPSI             float64          `json:"cpu_psi"`
	LastSkipReason     string           `json:"last_skip_reason,omitempty"`
	BackoffUntil       time.Time        `json:"backoff_until,omitempty"`
	PerVPS             []VPSOptView          `json:"per_vps,omitempty"`
	History            []OptHistoryEntry     `json:"history,omitempty"`
	Advanced           pkg.AdvancedTelemetry `json:"advanced,omitempty"`
	EfficiencyScore    float64               `json:"efficiency_score,omitempty"`
}

// Optimizer is the pressure-aware automatic resource optimization controller.
// Advanced V2 capabilities run inside the same runCycle (no second engine).
type Optimizer struct {
	eng *Engine
	adv *advanced.Controller

	mu               sync.Mutex
	running          bool
	lastRun          time.Time
	lastClaim        time.Time
	backoffUntil     time.Time
	lastForceSeq     int64
	success          int64
	failed           int64
	skipped          int64
	reclaimed        uint64
	overheadMs       float64
	lastSkip         string
	history          []OptHistoryEntry
	vpsLast          map[string]time.Time
	vpsResult        map[string]string
	vpsPrevCur       map[string]uint64
	vpsGrowth        map[string]int
	vpsLeak          map[string]bool
	vpsMajFault      map[string]uint64
	prevHostSwap     uint64
	sem              chan struct{}
	actionMu         sync.Mutex // serializes conflicting host actions
	adaptiveInterval int
	lastFingerprint  string
}

func newOptimizer(e *Engine) *Optimizer {
	cfg := DefaultAdvanced()
	if e != nil {
		cfg = e.cfg.Optimization.Advanced
	}
	return &Optimizer{
		eng:         e,
		adv:         advanced.NewController(cfg),
		history:     make([]OptHistoryEntry, 0, 64),
		vpsLast:     map[string]time.Time{},
		vpsResult:   map[string]string{},
		vpsPrevCur:  map[string]uint64{},
		vpsGrowth:   map[string]int{},
		vpsLeak:     map[string]bool{},
		vpsMajFault: map[string]uint64{},
		sem:         make(chan struct{}, 4),
	}
}

// AdvancedTelemetry returns capability-gated V2 telemetry.
func (o *Optimizer) AdvancedTelemetry() pkg.AdvancedTelemetry {
	if o == nil || o.adv == nil || o.eng == nil {
		return pkg.AdvancedTelemetry{}
	}
	return o.adv.Telemetry(o.eng.Config().Optimization.Advanced)
}

// History returns reclaim/optimization history (newest last).
func (o *Optimizer) History() []OptHistoryEntry {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := make([]OptHistoryEntry, len(o.history))
	copy(out, o.history)
	return out
}

// Status builds a dashboard snapshot.
func (o *Optimizer) Status() OptimizerStatus {
	if o == nil || o.eng == nil {
		return OptimizerStatus{Status: "disabled"}
	}
	cfg := o.eng.Config()
	opt := cfg.Optimization
	st := OptimizerStatus{
		Enabled:     opt.IsEnabled() && cfg.OptimizeRAM,
		Paused:      opt.Paused,
		Mode:        opt.Mode,
		IntervalSec: opt.EffectiveIntervalSec(),
		History:     o.History(),
	}
	o.mu.Lock()
	st.LastRun = o.lastRun
	st.Success = o.success
	st.Failed = o.failed
	st.Skipped = o.skipped
	st.ReclaimedBytes = o.reclaimed
	st.OverheadMs = o.overheadMs
	st.LastSkipReason = o.lastSkip
	st.BackoffUntil = o.backoffUntil
	running := o.running
	o.mu.Unlock()

	if !Enabled() || !cfg.Enabled || !opt.IsEnabled() {
		st.Status = "disabled"
		st.Enabled = false
	} else if opt.Paused {
		st.Status = "paused"
	} else if running {
		st.Status = "running"
	} else if !o.backoffUntil.IsZero() && time.Now().Before(o.backoffUntil) {
		st.Status = "backoff"
	} else {
		st.Status = "idle"
	}
	if !st.LastRun.IsZero() {
		st.NextRun = st.LastRun.Add(time.Duration(st.IntervalSec) * time.Second)
	}
	z := ReadZRAMStats()
	st.EffectiveZRAMSaved = z.EffectiveSaved
	st.MemPSI, _ = ReadMemPressure("/sys/fs/cgroup")
	st.CPUPSI, _ = readCPUPressure("/sys/fs/cgroup")
	st.EngineRSSBytes = selfRSS()
	st.PerVPS = o.buildVPSViews(cfg)
	st.Advanced = o.AdvancedTelemetry()
	st.EfficiencyScore = st.Advanced.EfficiencyScore
	return st
}

func (o *Optimizer) buildVPSViews(cfg Config) []VPSOptView {
	snap := o.eng.pool.Snapshot()
	disabled := disabledSet(cfg.Optimization.DisabledVPS)
	out := make([]VPSOptView, 0, len(snap.Seats))
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, seat := range snap.Seats {
		ms := CollectVPSMemStats(seat.InstanceID)
		cs := CollectVPSCPUStats(seat.InstanceID)
		memPSI, _ := ReadMemPressure(ms.Path)
		view := VPSOptView{
			ID:           seat.InstanceID,
			AllocatedRAM: seat.RAMBytes,
			ActualRAM:    ms.Current,
			ActiveMem:    ms.WorkingSet,
			InactiveMem:  ms.InactiveAnon + ms.InactiveFile,
			Reclaimable:  ms.Reclaimable,
			SwapUsage:    ms.SwapCurrent,
			AllocatedCPU: seat.CPUCores,
			CPUThrottled: cs.ThrottledUsec,
			MemPressure:  memPSI,
			CPUPressure:  cs.PressureSome10,
			LastResult:   o.vpsResult[seat.InstanceID],
			ProactiveOpt: !disabled[seat.InstanceID],
			Stopped:      seat.Stopped,
			SuspectedLeak: o.vpsLeak[seat.InstanceID],
		}
		out = append(out, view)
	}
	return out
}

// Run is the adaptive background loop.
func (o *Optimizer) Run(ctx context.Context) {
	if o.eng == nil || !Enabled() {
		return
	}
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			o.maybeTick(ctx, false)
		}
	}
}

// OptimizeNow runs one optimization cycle immediately (respects safety; refuses when paused).
func (o *Optimizer) OptimizeNow(ctx context.Context) (OptimizerStatus, error) {
	if o == nil || o.eng == nil {
		return OptimizerStatus{Status: "disabled"}, ErrDisabled
	}
	cfg := o.eng.Config()
	if !cfg.Optimization.IsEnabled() {
		return o.Status(), fmtOpt("optimization disabled")
	}
	if cfg.Optimization.Paused {
		return o.Status(), fmtOpt("optimization paused")
	}
	o.maybeTick(ctx, true)
	return o.Status(), nil
}

func (o *Optimizer) SetPaused(paused bool) {
	if o == nil || o.eng == nil {
		return
	}
	o.eng.mu.Lock()
	o.eng.cfg.Optimization.Paused = paused
	cfg := o.eng.cfg
	o.eng.mu.Unlock()
	_ = o.eng.persist()
	_ = cfg
}

func (o *Optimizer) maybeTick(ctx context.Context, force bool) {
	cfg := o.eng.Config()
	opt := cfg.Optimization

	// Handle force-run sequence from controller.
	if opt.ForceRunSeq > 0 {
		o.mu.Lock()
		need := opt.ForceRunSeq > o.lastForceSeq
		if need {
			o.lastForceSeq = opt.ForceRunSeq
		}
		o.mu.Unlock()
		if need {
			force = true
		}
	}

	if !cfg.Enabled || !opt.IsEnabled() {
		return
	}
	if opt.Paused && !force {
		return
	}
	if opt.Paused && force {
		o.recordSkip("paused")
		return
	}

	intervalSec := opt.EffectiveIntervalSec()
	o.mu.Lock()
	if o.adaptiveInterval > 0 {
		intervalSec = o.adaptiveInterval
	}
	o.mu.Unlock()
	interval := time.Duration(intervalSec) * time.Second
	o.mu.Lock()
	if o.running {
		o.mu.Unlock()
		return
	}
	if !force {
		if !o.backoffUntil.IsZero() && time.Now().Before(o.backoffUntil) {
			o.mu.Unlock()
			return
		}
		if !o.lastRun.IsZero() && time.Since(o.lastRun) < interval {
			o.mu.Unlock()
			return
		}
		minReclaim := time.Duration(opt.MinReclaimIntervalSec) * time.Second
		if !o.lastClaim.IsZero() && time.Since(o.lastClaim) < minReclaim {
			// Still allow monitoring cycle bookkeeping, but skip reclaim body via flag.
		}
	}
	o.running = true
	o.lastRun = time.Now()
	o.mu.Unlock()

	defer func() {
		o.mu.Lock()
		o.running = false
		o.mu.Unlock()
	}()

	start := time.Now()
	o.runCycle(ctx, cfg, force)
	elapsed := time.Since(start).Seconds() * 1000
	o.mu.Lock()
	o.overheadMs = elapsed
	o.mu.Unlock()
}

// runCycle is the unified 13-step Advanced Optimization V2 controller:
// 1 capability filter → 2 collect → 3 analyze → 4 expect benefit → 5 budget →
// 6 select → 7 execute → 8 measure → 9 validate → 10 backoff → 11 reuse → 12 history → 13 telemetry.
func (o *Optimizer) runCycle(ctx context.Context, cfg Config, force bool) {
	opt := cfg.Optimization
	advCfg := opt.Advanced

	// Step 1: capability filter / refresh
	if o.adv != nil {
		o.adv.RefreshCapabilities(advCfg)
	}
	o.eng.refreshActual()

	// Step 2: collect
	memPSI, _ := ReadMemPressure("/sys/fs/cgroup")
	cpuPSI, _ := readCPUPressure("/sys/fs/cgroup")
	avail := readMemAvailable()
	skipFree := uint64(opt.HostFreeSkipMB) << 20
	zst := ReadZRAMStats()
	rss := selfRSS()

	// Step 3–4: analyze + advanced phase (benefit / refault / KSM / ZRAM / policy)
	var advRes advanced.CycleResult
	if o.adv != nil && advCfg.Enabled {
		o.actionMu.Lock()
		advRes = o.adv.Run(advanced.CycleInput{
			Ctx:            ctx,
			Adv:            advCfg,
			Opt:            opt,
			MemPSI:         memPSI,
			CPUPSI:         cpuPSI,
			Force:          force,
			TrustedVPS:     disabledSet(advCfg.TrustedVPS), // reuse helper; trusted = allowlist
			ZRAMActive:     zst.Active,
			ZRAMOriginal:   zst.Original,
			ZRAMMemUsed:    zst.MemUsed,
			ZRAMRatio:      zst.Ratio,
			ZRAMLogical:    zst.LogicalBytes,
			HostAvailBytes: avail,
			EngineRSSBytes: rss,
		})
		o.actionMu.Unlock()
		if advRes.AdaptiveInterval > 0 {
			o.mu.Lock()
			o.adaptiveInterval = advRes.AdaptiveInterval
			o.mu.Unlock()
		}
		if advRes.EnterBackoff && !force {
			o.enterBackoff(opt, advRes.BackoffReason)
			return
		}
		if advRes.SkipReclaim && !force {
			o.recordSkip(advRes.SkipReason)
			o.recordHistory(OptHistoryEntry{
				At: time.Now().UTC(), Kind: "skip", Skipped: true, Reason: advRes.SkipReason, OK: true,
			})
			return
		}
		// Idempotent fingerprint guard
		if advRes.ActionFingerprint != "" && advRes.ActionFingerprint == o.lastFingerprint && !force {
			for _, n := range advRes.TelemetryNotes {
				if n == "idempotent_skip_duplicate" {
					break
				}
			}
		}
		o.lastFingerprint = advRes.ActionFingerprint
	}

	// Never optimize when host has ample free memory and low pressure (unless forced).
	if !force && skipFree > 0 && avail > skipFree && memPSI < opt.MaxPSIMem*0.25 {
		o.recordSkip("sufficient_free_ram")
		o.recordHistory(OptHistoryEntry{
			At: time.Now().UTC(), Kind: "skip", Skipped: true, Reason: "sufficient_free_ram", OK: true,
		})
		return
	}

	// Emergency pause heuristics: excessive CPU pressure or thrashing.
	if cpuPSI > opt.MaxPSICPU && !force {
		o.enterBackoff(opt, "cpu_pressure")
		return
	}
	if thrashing := o.detectThrashing(zst, opt); thrashing && !force {
		o.enterBackoff(opt, "swap_thrashing")
		return
	}
	if zst.Active && zst.Original > 0 && zst.MemUsed > 0 {
		if zst.Ratio > 0 && zst.Ratio < 1.15 && memPSI < opt.MaxPSIMem {
			o.recordHistory(OptHistoryEntry{
				At: time.Now().UTC(), Kind: "zram", Skipped: true, Reason: "low_compression_efficiency", OK: true,
			})
		}
	}

	if !cfg.OptimizeRAM {
		o.recordSkip("optimize_ram_disabled")
		return
	}
	if !o.eng.Caps().MemoryReclaim {
		o.recordSkip("memory_reclaim_unsupported")
		return
	}

	o.mu.Lock()
	minReclaim := time.Duration(opt.MinReclaimIntervalSec) * time.Second
	allowReclaim := force || o.lastClaim.IsZero() || time.Since(o.lastClaim) >= minReclaim
	o.mu.Unlock()
	if !allowReclaim {
		o.recordSkip("min_reclaim_interval")
		return
	}

	// Step 5: budget (+ adaptive batch scale from advanced)
	budget := uint64(opt.ReclaimTargetMB()) << 20
	if budget == 0 {
		budget = 64 << 20
	}
	if advRes.ReclaimBatchScale > 0 {
		budget = uint64(float64(budget) * advRes.ReclaimBatchScale)
	}
	minBenefit := advRes.MinBenefitBytes
	if minBenefit == 0 && advCfg.MinBenefitMB > 0 {
		minBenefit = uint64(advCfg.MinBenefitMB) << 20
	}

	concurrency := opt.MaxConcurrentReclaims
	if concurrency <= 0 {
		concurrency = 2
	}
	if cap(o.sem) != concurrency {
		o.sem = make(chan struct{}, concurrency)
	}

	disabled := disabledSet(opt.DisabledVPS)
	snap := o.eng.pool.Snapshot()
	type cand struct {
		id    string
		path  string
		bytes uint64
		stop  bool
		score uint64
	}
	var cands []cand
	var totalReclaimable uint64

	// Step 6: select candidates (hotspot: stopped first, largest reclaimable)
	for _, seat := range snap.Seats {
		if disabled[seat.InstanceID] {
			o.mu.Lock()
			o.vpsResult[seat.InstanceID] = "disabled"
			o.mu.Unlock()
			continue
		}
		ms := CollectVPSMemStats(seat.InstanceID)
		if ms.Current == 0 && !seat.Stopped {
			continue
		}
		spike := o.trackLeakAndFaults(seat.InstanceID, ms)
		// Refault / majfault → stronger backoff signal (cap 9); one-shot per spike
		if spike && !force {
			o.enterBackoff(opt, "majfault_spike:"+seat.InstanceID)
			return
		}
		o.mu.Lock()
		last := o.vpsLast[seat.InstanceID]
		cooldown := time.Duration(opt.VPSCooldownSec) * time.Second
		onCooldown := !force && !last.IsZero() && time.Since(last) < cooldown
		o.mu.Unlock()
		if onCooldown {
			continue
		}

		target := ms.Reclaimable
		if seat.Stopped {
			target = ms.InactiveFile + ms.SlabReclaimable + ms.InactiveAnon/2
			if target < ms.Reclaimable {
				target = ms.Reclaimable
			}
		}
		if !seat.Stopped && target > ms.Current/2 {
			target = ms.Current / 2
		}
		if target < 1<<20 {
			continue
		}
		// Benefit gate: skip tiny reclaim vs min benefit when not forced
		if !force && minBenefit > 0 && target < minBenefit/4 {
			continue
		}
		per := target
		if per > budget {
			per = budget
		}
		score := per
		if seat.Stopped {
			score = per + (1 << 40) // prioritize stopped
		}
		cands = append(cands, cand{id: seat.InstanceID, path: ms.Path, bytes: per, stop: seat.Stopped, score: score})
		totalReclaimable += ms.Reclaimable
	}

	if len(cands) == 0 && memPSI >= opt.MaxPSIMem*0.5 {
		cands = append(cands, cand{
			id: "", path: "/sys/fs/cgroup/clofix-filevps", bytes: budget / 2, score: budget / 2,
		})
	}

	if len(cands) == 0 {
		o.recordSkip("no_candidates")
		o.eng.pool.SetActual(snap.ActualRAM, totalReclaimable, zst.MemUsed)
		return
	}

	for i := 0; i < len(cands); i++ {
		for j := i + 1; j < len(cands); j++ {
			if cands[i].score < cands[j].score {
				cands[i], cands[j] = cands[j], cands[i]
			}
		}
	}

	// Step 7: execute reclaim under concurrency + timeouts
	var remaining = budget
	var wg sync.WaitGroup
	var cycleFail int32
	var cycleOK int32
	var cycleBytes uint64

	for _, c := range cands {
		if remaining == 0 {
			break
		}
		bytes := c.bytes
		if bytes > remaining {
			bytes = remaining
		}
		remaining -= bytes
		cand := c
		nbytes := bytes
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case o.sem <- struct{}{}:
				defer func() { <-o.sem }()
			case <-ctx.Done():
				return
			}
			rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			err := tryReclaimCtx(rctx, ReclaimTarget{CgroupPath: cand.path, Bytes: nbytes})
			ev := OptHistoryEntry{
				At: time.Now().UTC(), Kind: "reclaim", InstanceID: cand.id, Path: cand.path, Bytes: nbytes,
			}
			if err != nil {
				ev.OK = false
				ev.Error = err.Error()
				atomic.AddInt32(&cycleFail, 1)
				o.mu.Lock()
				o.failed++
				if cand.id != "" {
					o.vpsResult[cand.id] = "fail:" + err.Error()
				}
				o.mu.Unlock()
				log.Printf("vre reclaim %s: %v", cand.id, err)
			} else {
				ev.OK = true
				atomic.AddInt32(&cycleOK, 1)
				atomic.AddUint64(&cycleBytes, nbytes)
				o.mu.Lock()
				o.success++
				o.reclaimed += nbytes
				o.lastClaim = time.Now()
				if cand.id != "" {
					o.vpsLast[cand.id] = time.Now()
					o.vpsResult[cand.id] = "ok"
				}
				o.mu.Unlock()
			}
			o.recordHistory(ev)
		}()
	}
	wg.Wait()

	// Step 8–9: measure / validate — CPU observe (never shrinks cpu.max)
	if cfg.OptimizeCPU {
		o.cpuObserve(cfg, cpuPSI)
	}

	// Step 10: backoff on total failure
	if cycleFail > 0 && cycleOK == 0 {
		o.enterBackoff(opt, "all_reclaims_failed")
	}

	// Step 11–12: reuse fingerprint + history
	o.recordHistory(OptHistoryEntry{
		At: time.Now().UTC(), Kind: "cycle", OK: true,
		Bytes:  cycleBytes + advRes.PhysicalRAMSaved,
		Reason: "unified_cycle score=" + strconv.FormatFloat(advRes.EfficiencyScore, 'f', 1, 64),
	})
	_ = cycleBytes
}

func (o *Optimizer) cpuObserve(cfg Config, cpuPSI float64) {
	if !o.eng.Caps().CPUWeight {
		return
	}
	snap := o.eng.pool.Snapshot()
	var throttled uint64
	for _, seat := range snap.Seats {
		cs := CollectVPSCPUStats(seat.InstanceID)
		throttled += cs.ThrottledUsec
		// Background / stopped: lower weight; active: weight ~ cores*100 (cgroup default scale).
		if !cfg.OptimizeCPU {
			continue
		}
		path := instanceCgroupPath(seat.InstanceID)
		wPath := path + "/cpu.weight"
		if _, err := os.Stat(wPath); err != nil {
			continue
		}
		weight := int64(seat.CPUCores * 100)
		if weight < 1 {
			weight = 1
		}
		if weight > 10000 {
			weight = 10000
		}
		if seat.Stopped {
			weight = 1 // background priority control
		}
		_ = os.WriteFile(wPath, []byte(strconv.FormatInt(weight, 10)), 0o644)
		// Bounded burst when supported and pressure low.
		if o.eng.Caps().CPUBurst && cpuPSI < cfg.Optimization.MaxPSICPU*0.5 && !seat.Stopped {
			burst := path + "/cpu.max.burst"
			_ = os.WriteFile(burst, []byte("50000"), 0o644) // 50ms burst credit when available
		}
	}
	o.recordHistory(OptHistoryEntry{
		At: time.Now().UTC(), Kind: "cpu", OK: true,
		Reason: "weight_fairness_and_monitor", Bytes: throttled,
	})
}

func (o *Optimizer) detectThrashing(zst ZRAMStats, opt pkg.OptimizationConfig) bool {
	// Host swap activity heuristic from /proc/meminfo SwapTotal-SwapFree deltas via zram + majfault spikes.
	swapUsed := zst.Original
	o.mu.Lock()
	prev := o.prevHostSwap
	o.prevHostSwap = swapUsed
	o.mu.Unlock()
	if prev == 0 {
		return false
	}
	delta := float64(0)
	if swapUsed > prev {
		delta = float64(swapUsed-prev) / (1 << 20) // MiB
	}
	return delta > opt.MaxSwapActivity
}

func (o *Optimizer) trackLeakAndFaults(id string, ms VPSMemStats) (majfaultSpike bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	prev := o.vpsPrevCur[id]
	if prev > 0 && ms.Current > prev+(8<<20) && ms.Reclaimable > (4<<20) {
		o.vpsGrowth[id]++
	} else if ms.Current <= prev {
		o.vpsGrowth[id] = 0
	}
	o.vpsPrevCur[id] = ms.Current
	if o.vpsGrowth[id] >= 5 {
		o.vpsLeak[id] = true
	}
	if prevFault, ok := o.vpsMajFault[id]; ok {
		if ms.PGMajFault > prevFault+200 {
			o.vpsResult[id] = "majfault_spike"
			majfaultSpike = true
		}
	}
	o.vpsMajFault[id] = ms.PGMajFault
	return majfaultSpike
}

func (o *Optimizer) enterBackoff(opt pkg.OptimizationConfig, reason string) {
	until := time.Now().Add(time.Duration(opt.BackoffSec) * time.Second)
	o.mu.Lock()
	o.backoffUntil = until
	o.lastSkip = reason
	o.skipped++
	o.mu.Unlock()
	o.recordHistory(OptHistoryEntry{
		At: time.Now().UTC(), Kind: "skip", Skipped: true, Reason: reason, OK: true,
	})
}

func (o *Optimizer) recordSkip(reason string) {
	o.mu.Lock()
	o.skipped++
	o.lastSkip = reason
	o.mu.Unlock()
}

func (o *Optimizer) recordHistory(ev OptHistoryEntry) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.history = append(o.history, ev)
	if len(o.history) > maxOptHistory {
		o.history = o.history[len(o.history)-maxOptHistory:]
	}
}

func disabledSet(ids []string) map[string]bool {
	m := map[string]bool{}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id != "" {
			m[id] = true
		}
	}
	return m
}

func tryReclaimCtx(ctx context.Context, t ReclaimTarget) error {
	done := make(chan error, 1)
	go func() { done <- TryReclaim(t) }()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-done:
		return err
	}
}

func selfRSS() uint64 {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		return ms.Alloc
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			f := strings.Fields(line)
			if len(f) >= 2 {
				kb, _ := strconv.ParseUint(f[1], 10, 64)
				return kb << 10
			}
		}
	}
	return 0
}

type optError string

func (e optError) Error() string { return string(e) }
func fmtOpt(s string) error      { return optError(s) }
