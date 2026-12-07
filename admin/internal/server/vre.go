package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/clofix/filevps/worker/pkg/vresource"
)

type vreStore struct {
	sync.Mutex
	path    string
	Config  vresource.Config `json:"config"`
	History []vreHistoryEntry `json:"history"`
	Rollback json.RawMessage `json:"rollback,omitempty"`
	// AutoOptimizeHealed records a one-time migration that turns Auto Optimize
	// back on when older settings forms accidentally persisted enabled=false.
	AutoOptimizeHealed bool `json:"auto_optimize_healed,omitempty"`
}

type vreHistoryEntry struct {
	At      time.Time `json:"at"`
	Actor   string    `json:"actor,omitempty"`
	Action  string    `json:"action"`
	Summary string    `json:"summary"`
}

func vreBuildEnabled() bool {
	raw, ok := os.LookupEnv(vresource.EnvEnabled)
	if !ok || strings.TrimSpace(raw) == "" {
		return false
	}
	v, err := strconv.ParseBool(strings.TrimSpace(raw))
	return err == nil && v
}

func loadVRE(dir string) *vreStore {
	d := &vreStore{path: filepath.Join(dir, "vre.json"), Config: vresource.DefaultConfig()}
	b, err := os.ReadFile(d.path)
	if err == nil {
		_ = json.Unmarshal(b, d)
	}
	d.Config.Normalize()
	// One-time heal: default Auto Optimize is on. Older UI applies could persist enabled=false.
	if !d.AutoOptimizeHealed && !d.Config.Optimization.IsEnabled() && !d.Config.Optimization.Paused {
		d.Config.Optimization.SetEnabled(true)
		d.AutoOptimizeHealed = true
		_ = d.save()
	}
	return d
}

func (d *vreStore) save() error {
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	tmp := d.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, d.path)
}

func (d *vreStore) pushHistory(actor, action, summary string) {
	d.History = append(d.History, vreHistoryEntry{At: time.Now().UTC(), Actor: actor, Action: action, Summary: summary})
	if len(d.History) > 100 {
		d.History = d.History[len(d.History)-100:]
	}
}

func (s *Server) syncSchedFromVRE() {
	if !vreBuildEnabled() {
		s.Sched.VREMode = false
		return
	}
	s.vre.Lock()
	cfg := s.vre.Config
	s.vre.Unlock()
	s.Sched.VREMode = true
	if cfg.MaxPSIMem > 0 {
		s.Sched.MaxPSIMem = cfg.MaxPSIMem
	}
}

func (s *Server) vreRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/vre", s.auth(s.getVREOverview))
	mux.HandleFunc("GET /api/vre/overview", s.auth(s.getVREOverview))
	mux.HandleFunc("GET /api/vre/settings", s.auth(s.getVRESettings))
	mux.HandleFunc("PUT /api/vre/settings", s.auth(s.putVRESettings))
	mux.HandleFunc("POST /api/vre/validate", s.auth(s.validateVRESettings))
	mux.HandleFunc("POST /api/vre/apply", s.auth(s.applyVRESettings))
	mux.HandleFunc("POST /api/vre/reset", s.auth(s.resetVRESettings))
	mux.HandleFunc("POST /api/vre/rollback", s.auth(s.rollbackVRESettings))
	mux.HandleFunc("GET /api/vre/history", s.auth(s.getVREHistory))
	mux.HandleFunc("GET /api/vre/vps", s.auth(s.getVREVPS))
	mux.HandleFunc("GET /api/vre/gate", s.auth(s.getVREGate))
	mux.HandleFunc("GET /api/vre/optimization", s.auth(s.getVREOptimization))
	mux.HandleFunc("PUT /api/vre/optimization", s.auth(s.putVREOptimization))
	mux.HandleFunc("GET /api/vre/optimization/capabilities", s.auth(s.getVRECapabilities))
	mux.HandleFunc("POST /api/vre/optimization/run", s.auth(s.runVREOptimization))
	mux.HandleFunc("POST /api/vre/optimization/pause", s.auth(s.pauseVREOptimization))
	mux.HandleFunc("POST /api/vre/optimization/resume", s.auth(s.resumeVREOptimization))
}

func (s *Server) requireVRE(w http.ResponseWriter) bool {
	if !vreBuildEnabled() {
		fail(w, http.StatusNotFound, "Virtual Resource Engine is not enabled on this installation")
		return false
	}
	return true
}

func (s *Server) requireVREAdmin(w http.ResponseWriter, r *http.Request) bool {
	if !s.requireVRE(w) {
		return false
	}
	if !isAdmin(r) {
		fail(w, http.StatusForbidden, "Virtual Resource Engine is limited to CloFix administrators")
		return false
	}
	return true
}

func (s *Server) getVREGate(w http.ResponseWriter, r *http.Request) {
	if !isAdmin(r) {
		fail(w, http.StatusForbidden, "Virtual Resource Engine is limited to CloFix administrators")
		return
	}
	writeJSON(w, 200, map[string]any{
		"enabled":    vreBuildEnabled(),
		"build_gate": vreBuildEnabled(),
		"env":        vresource.EnvEnabled,
	})
}

func (s *Server) getVREOverview(w http.ResponseWriter, r *http.Request) {
	if !s.requireVREAdmin(w, r) {
		return
	}
	workers, _ := s.Store.ListWorkers()
	var pools []map[string]any
	totals := map[string]float64{
		"ram_total": 0, "ram_used": 0, "mem_available": 0,
		"cpu_cores": 0, "cpu_allocated": 0, "cpu_util": 0, "cpu_busy": 0,
		"virtual_ram": 0, "alloc_ram": 0, "virtual_cpu": 0, "alloc_cpu": 0,
		"vps_actual_ram": 0, "reclaimable_ram": 0,
		"zram_logical": 0, "zram_original": 0, "zram_compressed": 0, "zram_used": 0,
		"opt_success": 0, "opt_failed": 0, "opt_skipped": 0,
		"reclaimed_bytes": 0, "zram_saved": 0, "opt_overhead_ms": 0, "opt_engine_rss": 0,
		"psi_mem": 0, "psi_cpu": 0,
	}
	activeWorkers := 0
	lastOptUnix := int64(0)
	optStatus := "unknown"
	optMode := ""
	for _, wk := range workers {
		cp := wk.Capacity
		ramUsed := uint64(0)
		if cp.RAMTotal > cp.MemAvailable {
			ramUsed = cp.RAMTotal - cp.MemAvailable
		}
		cpuBusy := cp.CPUUtil * cp.CPUCores
		pools = append(pools, map[string]any{
			"worker_id":         wk.ID,
			"status":            wk.Status,
			"vre_enabled":       cp.VREEnabled,
			"virtual_ram":       cp.VREVirtualRAM,
			"virtual_cpu":       cp.VREVirtualCPU,
			"alloc_ram":         cp.VREAllocRAM,
			"alloc_cpu":         cp.VREAllocCPU,
			"vps_actual_ram":    cp.VREActualRAM,
			"reclaimable_ram":   cp.VREReclaimableRAM,
			"ram_total":         cp.RAMTotal,
			"ram_committed":     cp.RAMCommitted,
			"ram_used":          ramUsed,
			"mem_available":     cp.MemAvailable,
			"cpu_cores":         cp.CPUCores,
			"cpu_allocated":     cp.CPUAllocated,
			"cpu_busy":          cpuBusy,
			"cpu_util":          cp.CPUUtil,
			"psi_mem_some10":    cp.PSIMemSome10,
			"psi_cpu_some10":    cp.PSICPUSome10,
			"zram_active":       cp.ZRAMActive,
			"zram_logical":      cp.ZRAMLogical,
			"zram_original":     cp.ZRAMOriginal,
			"zram_compressed":   cp.ZRAMCompressed,
			"zram_used":         cp.ZRAMUsed,
			"opt_status":        cp.VREOptStatus,
			"opt_mode":          cp.VREOptMode,
			"opt_success":       cp.VREOptSuccess,
			"opt_failed":        cp.VREOptFailed,
			"opt_skipped":       cp.VREOptSkipped,
			"reclaimed_bytes":   cp.VREReclaimedBytes,
			"zram_saved":        cp.VREZRAMSaved,
			"opt_overhead_ms":   cp.VREOptOverheadMs,
			"last_opt_unix":     cp.VRELastOptUnix,
			"opt_engine_rss":    cp.VREOptEngineRSS,
			"adv_efficiency":    cp.VREAdvEfficiencyScore,
			"adv_supported":     cp.VREAdvSupportedCaps,
			"adv_enabled_caps":  cp.VREAdvEnabledCaps,
			"adv_unsupported":   cp.VREAdvUnsupportedCaps,
			"adv_ram_saved":     cp.VREAdvPhysicalRAMSaved,
			"adv_workload":      cp.VREAdvWorkloadProfile,
		})
		if wk.Status == "active" {
			activeWorkers++
			totals["ram_total"] += float64(cp.RAMTotal)
			totals["ram_used"] += float64(ramUsed)
			totals["mem_available"] += float64(cp.MemAvailable)
			totals["cpu_cores"] += cp.CPUCores
			totals["cpu_allocated"] += cp.CPUAllocated
			totals["cpu_busy"] += cpuBusy
			totals["cpu_util"] += cp.CPUUtil
			totals["virtual_ram"] += float64(cp.VREVirtualRAM)
			totals["alloc_ram"] += float64(cp.VREAllocRAM)
			totals["virtual_cpu"] += cp.VREVirtualCPU
			totals["alloc_cpu"] += cp.VREAllocCPU
			totals["vps_actual_ram"] += float64(cp.VREActualRAM)
			totals["reclaimable_ram"] += float64(cp.VREReclaimableRAM)
			totals["zram_logical"] += float64(cp.ZRAMLogical)
			totals["zram_original"] += float64(cp.ZRAMOriginal)
			totals["zram_compressed"] += float64(cp.ZRAMCompressed)
			totals["zram_used"] += float64(cp.ZRAMUsed)
			totals["opt_success"] += float64(cp.VREOptSuccess)
			totals["opt_failed"] += float64(cp.VREOptFailed)
			totals["opt_skipped"] += float64(cp.VREOptSkipped)
			totals["reclaimed_bytes"] += float64(cp.VREReclaimedBytes)
			totals["zram_saved"] += float64(cp.VREZRAMSaved)
			totals["opt_overhead_ms"] += cp.VREOptOverheadMs
			totals["opt_engine_rss"] += float64(cp.VREOptEngineRSS)
			totals["psi_mem"] += cp.PSIMemSome10
			totals["psi_cpu"] += cp.PSICPUSome10
			totals["adv_efficiency"] += cp.VREAdvEfficiencyScore
			totals["adv_supported"] += float64(cp.VREAdvSupportedCaps)
			totals["adv_enabled_caps"] += float64(cp.VREAdvEnabledCaps)
			totals["adv_unsupported"] += float64(cp.VREAdvUnsupportedCaps)
			totals["adv_ram_saved"] += float64(cp.VREAdvPhysicalRAMSaved)
			if cp.VRELastOptUnix > lastOptUnix {
				lastOptUnix = cp.VRELastOptUnix
			}
			if cp.VREOptStatus != "" {
				optStatus = cp.VREOptStatus
			}
			if cp.VREOptMode != "" {
				optMode = cp.VREOptMode
			}
		}
	}
	if activeWorkers > 0 {
		totals["adv_efficiency"] /= float64(activeWorkers)
	}
	avgCPUUtil := 0.0
	avgOverhead := 0.0
	avgPSIMem := 0.0
	avgPSICPU := 0.0
	if activeWorkers > 0 {
		avgCPUUtil = totals["cpu_util"] / float64(activeWorkers)
		avgOverhead = totals["opt_overhead_ms"] / float64(activeWorkers)
		avgPSIMem = totals["psi_mem"] / float64(activeWorkers)
		avgPSICPU = totals["psi_cpu"] / float64(activeWorkers)
	}
	s.vre.Lock()
	cfg := s.vre.Config
	hist := append([]vreHistoryEntry{}, s.vre.History...)
	s.vre.Unlock()
	if optMode == "" {
		optMode = cfg.Optimization.Mode
	}
	writeJSON(w, 200, map[string]any{
		"enabled":   true,
		"config":    cfg,
		"workers":   pools,
		"history":   hist,
		"sched_vre": s.Sched.VREMode,
		"optimization": map[string]any{
			"enabled":          cfg.Optimization.IsEnabled(),
			"paused":           cfg.Optimization.Paused,
			"mode":             cfg.Optimization.Mode,
			"interval_sec":     cfg.Optimization.EffectiveIntervalSec(),
			"status":           optStatus,
			"success":          int64(totals["opt_success"]),
			"failed":           int64(totals["opt_failed"]),
			"skipped":          int64(totals["opt_skipped"]),
			"reclaimed_bytes":  uint64(totals["reclaimed_bytes"]),
			"zram_saved":       uint64(totals["zram_saved"]),
			"overhead_ms":      avgOverhead,
			"engine_rss":       uint64(totals["opt_engine_rss"]),
			"last_opt_unix":    lastOptUnix,
			"force_run_seq":    cfg.Optimization.ForceRunSeq,
			"advanced":         cfg.Optimization.Advanced,
			"efficiency_score": totals["adv_efficiency"],
			"adv_supported":    int(totals["adv_supported"]),
			"adv_enabled_caps": int(totals["adv_enabled_caps"]),
			"adv_unsupported":  int(totals["adv_unsupported"]),
			"adv_ram_saved":    uint64(totals["adv_ram_saved"]),
		},
		"totals": map[string]any{
			"workers":          activeWorkers,
			"ram_total":        uint64(totals["ram_total"]),
			"ram_used":         uint64(totals["ram_used"]),
			"mem_available":    uint64(totals["mem_available"]),
			"cpu_cores":        totals["cpu_cores"],
			"cpu_allocated":    totals["cpu_allocated"],
			"cpu_busy":         totals["cpu_busy"],
			"cpu_util":         avgCPUUtil,
			"virtual_ram":      uint64(totals["virtual_ram"]),
			"alloc_ram":        uint64(totals["alloc_ram"]),
			"virtual_cpu":      totals["virtual_cpu"],
			"alloc_cpu":        totals["alloc_cpu"],
			"vps_actual_ram":   uint64(totals["vps_actual_ram"]),
			"reclaimable_ram":  uint64(totals["reclaimable_ram"]),
			"zram_logical":     uint64(totals["zram_logical"]),
			"zram_original":    uint64(totals["zram_original"]),
			"zram_compressed":  uint64(totals["zram_compressed"]),
			"zram_used":        uint64(totals["zram_used"]),
			"psi_mem_some10":   avgPSIMem,
			"psi_cpu_some10":   avgPSICPU,
		},
	})
}

func (s *Server) getVRESettings(w http.ResponseWriter, r *http.Request) {
	if !s.requireVREAdmin(w, r) {
		return
	}
	s.vre.Lock()
	defer s.vre.Unlock()
	writeJSON(w, 200, s.vre.Config)
}

func (s *Server) validateVREPayload(in vresource.Config) error {
	in.Normalize()
	if in.VRAMPool.Factor < 0 || in.VCPUPool.Factor < 0 {
		return errVRE("pool factor must be non-negative")
	}
	if in.MaxPSIMem < 1 || in.MaxPSIMem > 100 {
		return errVRE("max_psi_mem must be between 1 and 100")
	}
	return nil
}

type vreError string

func (e vreError) Error() string { return string(e) }
func errVRE(s string) error      { return vreError(s) }

func (s *Server) validateVRESettings(w http.ResponseWriter, r *http.Request) {
	if !s.requireVREAdmin(w, r) {
		return
	}
	if !isAdmin(r) {
		fail(w, 403, "VRE settings require administrator access")
		return
	}
	var in vresource.Config
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in) != nil {
		fail(w, 400, "invalid VRE settings payload")
		return
	}
	if err := s.validateVREPayload(in); err != nil {
		fail(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "config": in})
}

func (s *Server) putVRESettings(w http.ResponseWriter, r *http.Request) {
	s.applyVRESettings(w, r)
}

func (s *Server) applyVRESettings(w http.ResponseWriter, r *http.Request) {
	if !s.requireVREAdmin(w, r) {
		return
	}
	if !isAdmin(r) {
		fail(w, 403, "VRE settings require administrator access")
		return
	}
	var in vresource.Config
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in) != nil {
		fail(w, 400, "invalid VRE settings payload")
		return
	}
	if err := s.validateVREPayload(in); err != nil {
		fail(w, 400, err.Error())
		return
	}
	s.vre.Lock()
	prev, _ := json.Marshal(s.vre.Config)
	s.vre.Rollback = prev
	if in.Optimization.ForceRunSeq < s.vre.Config.Optimization.ForceRunSeq {
		in.Optimization.ForceRunSeq = s.vre.Config.Optimization.ForceRunSeq
	}
	if in.Optimization.Mode == "" {
		in.Optimization = s.vre.Config.Optimization
	}
	s.vre.Config = in
	s.vre.Config.Normalize()
	s.vre.pushHistory(authEmail(r), "apply", "updated VRE pool settings")
	err := s.vre.save()
	cfg := s.vre.Config
	s.vre.Unlock()
	if err != nil {
		fail(w, 500, "could not persist VRE settings")
		return
	}
	s.syncSchedFromVRE()
	writeJSON(w, 200, cfg)
}

func (s *Server) resetVRESettings(w http.ResponseWriter, r *http.Request) {
	if !s.requireVREAdmin(w, r) {
		return
	}
	if !isAdmin(r) {
		fail(w, 403, "VRE settings require administrator access")
		return
	}
	s.vre.Lock()
	prev, _ := json.Marshal(s.vre.Config)
	s.vre.Rollback = prev
	s.vre.Config = vresource.DefaultConfig()
	s.vre.Config.Normalize()
	s.vre.pushHistory(authEmail(r), "reset", "reset VRE to defaults")
	err := s.vre.save()
	cfg := s.vre.Config
	s.vre.Unlock()
	if err != nil {
		fail(w, 500, "could not reset VRE settings")
		return
	}
	s.syncSchedFromVRE()
	writeJSON(w, 200, cfg)
}

func (s *Server) rollbackVRESettings(w http.ResponseWriter, r *http.Request) {
	if !s.requireVREAdmin(w, r) {
		return
	}
	if !isAdmin(r) {
		fail(w, 403, "VRE settings require administrator access")
		return
	}
	s.vre.Lock()
	if len(s.vre.Rollback) == 0 {
		s.vre.Unlock()
		fail(w, 400, "no rollback snapshot")
		return
	}
	var cfg vresource.Config
	if err := json.Unmarshal(s.vre.Rollback, &cfg); err != nil {
		s.vre.Unlock()
		fail(w, 500, "corrupt rollback snapshot")
		return
	}
	cfg.Normalize()
	s.vre.Config = cfg
	s.vre.Rollback = nil
	s.vre.pushHistory(authEmail(r), "rollback", "restored previous VRE settings")
	err := s.vre.save()
	out := s.vre.Config
	s.vre.Unlock()
	if err != nil {
		fail(w, 500, "could not rollback VRE settings")
		return
	}
	s.syncSchedFromVRE()
	writeJSON(w, 200, out)
}

func (s *Server) getVREHistory(w http.ResponseWriter, r *http.Request) {
	if !s.requireVREAdmin(w, r) {
		return
	}
	s.vre.Lock()
	defer s.vre.Unlock()
	writeJSON(w, 200, s.vre.History)
}

func (s *Server) getVREVPS(w http.ResponseWriter, r *http.Request) {
	if !s.requireVREAdmin(w, r) {
		return
	}
	inst, _ := s.Store.ListInstances()
	var rows []map[string]any
	for _, in := range inst {
		rows = append(rows, map[string]any{
			"id":         in.ID,
			"worker_id":  in.WorkerID,
			"state":      in.State,
			"ram_mb":     in.Spec.RAMMB,
			"cpu":        in.Spec.CPU,
			"disk_mb":    in.Spec.DiskMB,
		})
	}
	writeJSON(w, 200, rows)
}

func (s *Server) vreConfigForWorker() json.RawMessage {
	if !vreBuildEnabled() || s.vre == nil {
		return nil
	}
	s.vre.Lock()
	defer s.vre.Unlock()
	b, _ := json.Marshal(s.vre.Config)
	return b
}

func (s *Server) getVREOptimization(w http.ResponseWriter, r *http.Request) {
	if !s.requireVREAdmin(w, r) {
		return
	}
	s.vre.Lock()
	opt := s.vre.Config.Optimization
	s.vre.Unlock()
	// Reuse overview aggregation for live counters.
	workers, _ := s.Store.ListWorkers()
	var success, failed, skipped int64
	var reclaimed, zsaved uint64
	var overhead float64
	var n int
	status := "idle"
	for _, wk := range workers {
		if wk.Status != "active" {
			continue
		}
		n++
		cp := wk.Capacity
		success += cp.VREOptSuccess
		failed += cp.VREOptFailed
		skipped += cp.VREOptSkipped
		reclaimed += cp.VREReclaimedBytes
		zsaved += cp.VREZRAMSaved
		overhead += cp.VREOptOverheadMs
		if cp.VREOptStatus != "" {
			status = cp.VREOptStatus
		}
	}
	if n > 0 {
		overhead /= float64(n)
	}
	if opt.Paused {
		status = "paused"
	} else if !opt.IsEnabled() {
		status = "disabled"
	}
	var effScore float64
	var advSupported, advEnabled, advUnsupported int
	var advSaved uint64
	var advN int
	for _, wk := range workers {
		if wk.Status != "active" {
			continue
		}
		advN++
		effScore += wk.Capacity.VREAdvEfficiencyScore
		advSupported += wk.Capacity.VREAdvSupportedCaps
		advEnabled += wk.Capacity.VREAdvEnabledCaps
		advUnsupported += wk.Capacity.VREAdvUnsupportedCaps
		advSaved += wk.Capacity.VREAdvPhysicalRAMSaved
	}
	if advN > 0 {
		effScore /= float64(advN)
	}
	writeJSON(w, 200, map[string]any{
		"config":           opt,
		"status":           status,
		"mode":             opt.Mode,
		"interval_sec":     opt.EffectiveIntervalSec(),
		"success":          success,
		"failed":           failed,
		"skipped":          skipped,
		"reclaimed_bytes":  reclaimed,
		"zram_saved":       zsaved,
		"overhead_ms":      overhead,
		"advanced":         opt.Advanced,
		"efficiency_score": effScore,
		"adv_supported":    advSupported,
		"adv_enabled_caps": advEnabled,
		"adv_unsupported":  advUnsupported,
		"adv_ram_saved":    advSaved,
	})
}

func (s *Server) getVRECapabilities(w http.ResponseWriter, r *http.Request) {
	if !s.requireVREAdmin(w, r) {
		return
	}
	s.vre.Lock()
	adv := s.vre.Config.Optimization.Advanced
	s.vre.Unlock()
	if adv.Capabilities == nil {
		adv = vresource.DefaultAdvanced()
	}
	// Build reports from config defaults + known IDs (live probe lives on workers).
	caps := make([]vresource.CapabilityReport, 0, len(vresource.AllAdvancedCapabilityIDs))
	for _, id := range vresource.AllAdvancedCapabilityIDs {
		cfg, ok := adv.Capabilities[id]
		status := vresource.CapDisabled
		if !adv.Enabled {
			status = vresource.CapDisabled
		} else if ok && cfg.Enabled {
			if strings.EqualFold(cfg.Mode, "monitor_only") {
				status = vresource.CapMonitorOnly
			} else if strings.EqualFold(cfg.Mode, "disabled") || !cfg.Enabled {
				status = vresource.CapDisabled
			} else {
				status = vresource.CapEnabled
			}
		}
		caps = append(caps, vresource.CapabilityReport{
			ID:     id,
			Name:   id,
			Status: status,
		})
	}
	workers, _ := s.Store.ListWorkers()
	var workerAdv []map[string]any
	for _, wk := range workers {
		if wk.Status != "active" || !wk.Capacity.VREEnabled {
			continue
		}
		workerAdv = append(workerAdv, map[string]any{
			"worker_id":        wk.ID,
			"efficiency_score": wk.Capacity.VREAdvEfficiencyScore,
			"supported":        wk.Capacity.VREAdvSupportedCaps,
			"enabled_caps":     wk.Capacity.VREAdvEnabledCaps,
			"unsupported":      wk.Capacity.VREAdvUnsupportedCaps,
			"physical_saved":   wk.Capacity.VREAdvPhysicalRAMSaved,
			"workload":         wk.Capacity.VREAdvWorkloadProfile,
		})
	}
	writeJSON(w, 200, map[string]any{
		"advanced":           adv,
		"capability_ids":     vresource.AllAdvancedCapabilityIDs,
		"capabilities":       caps,
		"workers":            workerAdv,
		"efficiency_method":  "score = clamp(0,100, 50 + 0.5*physical_RAM_saved_MiB - overhead_ms/10); measured savings only; ZRAM never counted as RAM",
		"note":               "UNSUPPORTED is authoritative on workers after kernel probe; controller lists configured intent",
	})
}

func (s *Server) putVREOptimization(w http.ResponseWriter, r *http.Request) {
	if !s.requireVREAdmin(w, r) {
		return
	}
	if !isAdmin(r) {
		fail(w, 403, "VRE optimization requires administrator access")
		return
	}
	var in vresource.OptimizationConfig
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in) != nil {
		fail(w, 400, "invalid optimization payload")
		return
	}
	s.vre.Lock()
	prev, _ := json.Marshal(s.vre.Config)
	s.vre.Rollback = prev
	// Preserve force_run_seq unless caller sets a higher value.
	if in.ForceRunSeq < s.vre.Config.Optimization.ForceRunSeq {
		in.ForceRunSeq = s.vre.Config.Optimization.ForceRunSeq
	}
	s.vre.Config.Optimization = in
	s.vre.Config.Normalize()
	s.vre.pushHistory(authEmail(r), "optimization", "updated optimization policy")
	err := s.vre.save()
	out := s.vre.Config.Optimization
	s.vre.Unlock()
	if err != nil {
		fail(w, 500, "could not persist optimization settings")
		return
	}
	s.syncSchedFromVRE()
	writeJSON(w, 200, out)
}

func (s *Server) runVREOptimization(w http.ResponseWriter, r *http.Request) {
	if !s.requireVREAdmin(w, r) {
		return
	}
	if !isAdmin(r) {
		fail(w, 403, "VRE optimization requires administrator access")
		return
	}
	s.vre.Lock()
	if s.vre.Config.Optimization.Paused {
		s.vre.Unlock()
		fail(w, 409, "optimization is paused; resume before Optimize Now")
		return
	}
	if !s.vre.Config.Optimization.IsEnabled() {
		s.vre.Unlock()
		fail(w, 409, "optimization is disabled")
		return
	}
	s.vre.Config.Optimization.ForceRunSeq++
	s.vre.pushHistory(authEmail(r), "optimize_now", "requested Optimize Now on workers")
	err := s.vre.save()
	seq := s.vre.Config.Optimization.ForceRunSeq
	s.vre.Unlock()
	if err != nil {
		fail(w, 500, "could not persist optimize-now request")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "force_run_seq": seq})
}

func (s *Server) pauseVREOptimization(w http.ResponseWriter, r *http.Request) {
	s.setVREOptPaused(w, r, true)
}

func (s *Server) resumeVREOptimization(w http.ResponseWriter, r *http.Request) {
	s.setVREOptPaused(w, r, false)
}

func (s *Server) setVREOptPaused(w http.ResponseWriter, r *http.Request, paused bool) {
	if !s.requireVREAdmin(w, r) {
		return
	}
	if !isAdmin(r) {
		fail(w, 403, "VRE optimization requires administrator access")
		return
	}
	s.vre.Lock()
	s.vre.Config.Optimization.Paused = paused
	action := "resume"
	if paused {
		action = "pause"
	}
	s.vre.pushHistory(authEmail(r), action, action+" optimization")
	err := s.vre.save()
	out := s.vre.Config.Optimization
	s.vre.Unlock()
	if err != nil {
		fail(w, 500, "could not persist pause state")
		return
	}
	writeJSON(w, 200, out)
}

func authEmail(r *http.Request) string {
	p := principalFrom(r)
	if p.Email != "" {
		return p.Email
	}
	if p.UserID != "" {
		return p.UserID
	}
	return p.Kind
}
