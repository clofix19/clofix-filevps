package vresource

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

// Engine is the worker-side VRE orchestrator. Nil-safe when disabled.
type Engine struct {
	mu            sync.RWMutex
	cfg           Config
	pool          *Pool
	caps          Capabilities
	opt           *Optimizer
	stateDir      string
	zramError     string
	zramAttempted string // fingerprint of last ZRAM attempt
}

// New creates an engine. When CLOFIX_VRE_ENABLED is false, returns a disabled stub.
func New(stateDir string) *Engine {
	e := &Engine{
		cfg:      DefaultConfig(),
		pool:     NewPool(),
		caps:     ProbeCapabilities(),
		stateDir: stateDir,
	}
	e.cfg.Normalize()
	e.opt = newOptimizer(e)
	e.loadPhysical()
	if e.cfg.Enabled {
		_ = e.applyPoolSizes()
		_ = e.loadPersisted()
	}
	return e
}

func (e *Engine) Active() bool {
	return e != nil && Enabled() && e.Config().Enabled
}

func (e *Engine) Config() Config {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.cfg
}

func (e *Engine) Caps() Capabilities {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.caps
}

func (e *Engine) Pool() *Pool { return e.pool }

func (e *Engine) Optimizer() *Optimizer { return e.opt }

func (e *Engine) loadPhysical() {
	ram := readMemTotal()
	cores := float64(runtime.NumCPU())
	reserve := uint64(e.cfg.HostReserveMB) << 20
	e.pool.SetPhysical(ram, cores, reserve)
}

func readMemTotal() uint64 {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, _ := strconv.ParseUint(fields[1], 10, 64)
				return kb << 10
			}
		}
	}
	return 0
}

func (e *Engine) applyPoolSizes() error {
	cfg := e.Config()
	return e.pool.ApplyFactors(cfg.VRAMPool.Factor, cfg.VCPUPool.Factor, cfg.VRAMPool.Absolute, cfg.VCPUPool.Cores)
}

// ApplyConfig merges new settings (only when build gate is true).
func (e *Engine) ApplyConfig(cfg Config) error {
	if !Enabled() {
		return ErrDisabled
	}
	cfg.Normalize()
	e.mu.Lock()
	e.cfg = cfg
	e.caps = ProbeCapabilities()
	e.mu.Unlock()
	if e.opt != nil && e.opt.adv != nil {
		e.opt.adv.RefreshCapabilities(cfg.Optimization.Advanced)
	}
	e.loadPhysical()
	if err := e.applyPoolSizes(); err != nil {
		return err
	}
	if cfg.ZRAM.Enabled {
		fp := fmt.Sprintf("%v|%d|%s|%d", cfg.ZRAM.Enabled, cfg.ZRAM.SizeMB, cfg.ZRAM.Algorithm, cfg.ZRAM.Priority)
		e.mu.RLock()
		same := e.zramAttempted == fp
		prevErr := e.zramError
		e.mu.RUnlock()
		if same && prevErr != "" {
			// Already tried this ZRAM config on a host without the module.
		} else if same && prevErr == "" && ReadZRAMStats().Active {
			// Already active for this config.
		} else {
			if err := EnsureZRAMEngine(cfg.ZRAM); err != nil {
				// Soft-fail: Docker Desktop / linuxkit often lack the zram module.
				e.mu.Lock()
				e.zramError = err.Error()
				e.zramAttempted = fp
				e.mu.Unlock()
				log.Printf("vre zram unavailable (config kept): %v", err)
			} else {
				e.mu.Lock()
				e.zramError = ""
				e.zramAttempted = fp
				e.mu.Unlock()
			}
		}
	} else {
		e.mu.Lock()
		e.zramError = ""
		e.zramAttempted = "disabled"
		e.mu.Unlock()
	}
	return e.persist()
}

func (e *Engine) persistPath() string {
	return filepath.Join(e.stateDir, "vre-config.json")
}

func (e *Engine) persist() error {
	if e.stateDir == "" {
		return nil
	}
	if err := os.MkdirAll(e.stateDir, 0o750); err != nil {
		return err
	}
	b, err := json.MarshalIndent(e.Config(), "", "  ")
	if err != nil {
		return err
	}
	tmp := e.persistPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, e.persistPath())
}

func (e *Engine) loadPersisted() error {
	b, err := os.ReadFile(e.persistPath())
	if err != nil {
		return nil
	}
	cfg, err := ParseConfigJSON(b)
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.cfg = cfg
	e.mu.Unlock()
	return e.applyPoolSizes()
}

// StartOptimizer runs the background loop until ctx is cancelled.
// The loop itself no-ops while VRE/optimization is disabled so it can
// become active after a later ApplyConfig without restarting the worker.
func (e *Engine) StartOptimizer(ctx context.Context) {
	if e == nil || !Enabled() {
		return
	}
	go e.opt.Run(ctx)
}

// RefreshStats updates pool actual/reclaimable/ZRAM counters from cgroups.
func (e *Engine) RefreshStats() {
	if e == nil {
		return
	}
	e.refreshActual()
}

func (e *Engine) refreshActual() {
	st := ReadZRAMStats()
	snap := e.pool.Snapshot()
	var actual, reclaimable uint64
	for _, s := range snap.Seats {
		ms := CollectVPSMemStats(s.InstanceID)
		actual += ms.Current
		reclaimable += ms.Reclaimable
	}
	// Logical unused seats (configured but not physically consumed) are also reclaimable headroom.
	if snap.AllocatedRAM > actual {
		reclaimable += snap.AllocatedRAM - actual
	}
	e.pool.SetActual(actual, reclaimable, st.MemUsed)
}

// Overview bundles pool + caps + zram + optimization for APIs/heartbeat.
func (e *Engine) Overview() map[string]any {
	if e == nil {
		return map[string]any{"enabled": false}
	}
	e.refreshActual()
	cfg := e.Config()
	e.mu.RLock()
	zerr := e.zramError
	e.mu.RUnlock()
	z := ReadZRAMStats()
	optStatus := e.opt.Status()
	out := map[string]any{
		"enabled":      e.Active(),
		"build_gate":   Enabled(),
		"config":       cfg,
		"capabilities": e.Caps(),
		"pool":         e.pool.Snapshot(),
		"zram":         z,
		"optimization": optStatus,
		"history":      e.opt.History(),
		"advanced":     optStatus.Advanced,
	}
	if zerr != "" {
		out["zram_error"] = zerr
	}
	return out
}

// OptimizeNow triggers one safety-gated optimization cycle.
func (e *Engine) OptimizeNow(ctx context.Context) (OptimizerStatus, error) {
	if e == nil || !Enabled() {
		return OptimizerStatus{Status: "disabled"}, ErrDisabled
	}
	return e.opt.OptimizeNow(ctx)
}

// SetOptimizationPaused pauses or resumes the automatic optimizer.
func (e *Engine) SetOptimizationPaused(paused bool) error {
	if e == nil || !Enabled() {
		return ErrDisabled
	}
	e.opt.SetPaused(paused)
	return nil
}

// CanAdmit reports whether the virtual pool has headroom (no mutation).
func (e *Engine) CanAdmit(id string, ram uint64, cpu float64) error {
	if !e.Active() {
		return nil
	}
	snap := e.pool.Snapshot()
	var usedRAM uint64
	var usedCPU float64
	for _, s := range snap.Seats {
		if s.InstanceID == id {
			continue
		}
		usedRAM += s.RAMBytes
		usedCPU += s.CPUCores
	}
	if usedRAM+ram > snap.VirtualRAM {
		return fmt.Errorf("%w: ram", ErrPoolExhausted)
	}
	if usedCPU+cpu > snap.VirtualCPU {
		return fmt.Errorf("%w: cpu", ErrPoolExhausted)
	}
	return nil
}

// AllocateSeat reserves a logical seat after successful create admission.
func (e *Engine) AllocateSeat(id string, ram uint64, cpu float64) error {
	if !e.Active() {
		return nil
	}
	snap := e.pool.Snapshot()
	if _, exists := seatByID(snap.Seats, id); exists {
		return e.pool.ResizeSeat(id, ram, cpu)
	}
	return e.pool.Allocate(id, ram, cpu)
}

func seatByID(seats []Seat, id string) (Seat, bool) {
	for _, s := range seats {
		if s.InstanceID == id {
			return s, true
		}
	}
	return Seat{}, false
}

// ReleaseSeat drops logical allocation (delete).
func (e *Engine) ReleaseSeat(id string) {
	if e == nil || !e.Active() {
		return
	}
	e.pool.Release(id)
}

// RestoreFromInventory rebuilds seats after restart.
func (e *Engine) RestoreFromInventory(seats []Seat) error {
	if !e.Active() {
		return nil
	}
	e.pool.RestoreSeats(seats)
	return e.applyPoolSizes()
}
