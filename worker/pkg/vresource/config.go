// Package vresource holds shared Virtual Resource Engine config types
// used by both the worker and the controller.
package vresource

import (
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"time"
)

// EnvEnabled is the build/deploy master switch. Default false.
const EnvEnabled = "CLOFIX_VRE_ENABLED"

// Optimization modes.
const (
	ModeBalanced   = "balanced"
	ModeAggressive = "aggressive"
	ModeMaxDensity = "max_density"
	// ModeCustom is defined in advanced.go as ModeCustom.
)

// Enabled reports whether VRE is turned on for this process (provider build gate).
func Enabled() bool {
	raw, ok := os.LookupEnv(EnvEnabled)
	if !ok || strings.TrimSpace(raw) == "" {
		return false
	}
	v, err := strconv.ParseBool(strings.TrimSpace(raw))
	return err == nil && v
}

// PoolConfig describes a logical virtual pool.
type PoolConfig struct {
	Factor   float64 `json:"factor"`
	Absolute uint64  `json:"absolute"`
	Cores    float64 `json:"cores"`
}

// ZRAMConfig is the host-wide zram device policy (never counted as RAM).
type ZRAMConfig struct {
	Enabled    bool   `json:"enabled"`
	SizeMB     int64  `json:"size_mb"`
	Algorithm  string `json:"algorithm"`
	MemLimitMB int64  `json:"mem_limit_mb"`
	Priority   int    `json:"priority"`
}

// OptimizationConfig controls the automatic resource optimization engine.
type OptimizationConfig struct {
	// Enabled defaults to true when omitted from JSON (nil pointer).
	Enabled               *bool    `json:"enabled"`
	Paused                bool     `json:"paused"`
	Mode                  string   `json:"mode"` // balanced|aggressive|max_density
	IntervalSec           int      `json:"interval_sec"` // 0 = mode default
	MaxReclaimMB          int64    `json:"max_reclaim_mb"`
	MaxConcurrentReclaims int      `json:"max_concurrent_reclaims"`
	MinReclaimIntervalSec int      `json:"min_reclaim_interval_sec"`
	VPSCooldownSec        int      `json:"vps_cooldown_sec"`
	MaxPSIMem             float64  `json:"max_psi_mem"`
	MaxPSICPU             float64  `json:"max_psi_cpu"`
	MaxSwapActivity       float64  `json:"max_swap_activity"` // heuristic threshold
	HostFreeSkipMB        int64    `json:"host_free_skip_mb"`
	BackoffSec            int      `json:"backoff_sec"`
	DisabledVPS           []string `json:"disabled_vps"`
	// ForceRunSeq is bumped by the controller to request Optimize Now on workers.
	ForceRunSeq int64 `json:"force_run_seq,omitempty"`
	// Advanced holds Advanced Optimization V2 policy (capability-gated).
	Advanced AdvancedConfig `json:"advanced"`
}

// Bool returns a *bool for JSON-friendly defaults.
func Bool(v bool) *bool { return &v }

// IsEnabled reports whether automatic optimization is on (default true).
func (o OptimizationConfig) IsEnabled() bool {
	return o.Enabled == nil || *o.Enabled
}

// SetEnabled sets the enabled flag explicitly.
func (o *OptimizationConfig) SetEnabled(v bool) {
	o.Enabled = Bool(v)
}

// AllowedZRAMAlgorithms are kernel-facing names shown in the admin dropdown.
var AllowedZRAMAlgorithms = []string{"lz4", "zstd", "lzo", "lzo-rle"}

// Config is the full VRE runtime configuration (applied only when Enabled()).
type Config struct {
	Enabled             bool               `json:"enabled"`
	VRAMPool            PoolConfig         `json:"vram_pool"`
	VCPUPool            PoolConfig         `json:"vcpu_pool"`
	ZRAM                ZRAMConfig         `json:"zram"`
	HostReserveMB       int64              `json:"host_reserve_mb"`
	DefaultSwapMB       int64              `json:"default_swap_mb"`
	OptimizeInterval    time.Duration      `json:"optimize_interval_ns"`
	OptimizeIntervalSec int                `json:"optimize_interval_sec"`
	ReclaimCooldownSec  int                `json:"reclaim_cooldown_sec"`
	MaxPSIMem           float64            `json:"max_psi_mem"`
	KeepSeatWhenStopped bool               `json:"keep_seat_when_stopped"`
	OptimizeRAM         bool               `json:"optimize_ram"`
	OptimizeCPU         bool               `json:"optimize_cpu"`
	Optimization        OptimizationConfig `json:"optimization"`
}

// DefaultOptimization returns Balanced-mode defaults.
func DefaultOptimization() OptimizationConfig {
	return OptimizationConfig{
		Enabled:               Bool(true),
		Paused:                false,
		Mode:                  ModeBalanced,
		IntervalSec:           0,
		MaxReclaimMB:          128,
		MaxConcurrentReclaims: 2,
		MinReclaimIntervalSec: 30,
		VPSCooldownSec:        120,
		MaxPSIMem:             25,
		MaxPSICPU:             40,
		MaxSwapActivity:       50,
		HostFreeSkipMB:        1024,
		BackoffSec:            120,
		DisabledVPS:           nil,
		Advanced:              DefaultAdvanced(),
	}
}

// ModeIntervalSec returns the monitoring interval for a mode.
func ModeIntervalSec(mode string) int {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case ModeAggressive:
		return 30
	case ModeMaxDensity, "maximum_density", "max-density":
		return 10
	case ModeCustom:
		return 60 // custom uses IntervalSec override when set
	default:
		return 60
	}
}

// EffectiveIntervalSec resolves interval from explicit override or mode.
func (o OptimizationConfig) EffectiveIntervalSec() int {
	if o.IntervalSec > 0 {
		return o.IntervalSec
	}
	return ModeIntervalSec(o.Mode)
}

// ReclaimTargetMB scales base max reclaim by mode.
func (o OptimizationConfig) ReclaimTargetMB() int64 {
	base := o.MaxReclaimMB
	if base <= 0 {
		base = 128
	}
	switch strings.ToLower(o.Mode) {
	case ModeAggressive:
		return base
	case ModeMaxDensity, "maximum_density", "max-density":
		return base * 2
	default:
		half := base / 2
		if half < 32 {
			return 32
		}
		return half
	}
}

// DefaultConfig returns safe defaults used when VRE is enabled but no saved config exists.
func DefaultConfig() Config {
	return Config{
		Enabled:             Enabled(),
		VRAMPool:            PoolConfig{Factor: 1.5},
		VCPUPool:            PoolConfig{Factor: 2.0},
		ZRAM:                ZRAMConfig{Enabled: false, Algorithm: "lz4", Priority: 100},
		HostReserveMB:       512,
		DefaultSwapMB:       0,
		OptimizeIntervalSec: 30,
		ReclaimCooldownSec:  60,
		MaxPSIMem:           25,
		KeepSeatWhenStopped: true,
		OptimizeRAM:         true,
		OptimizeCPU:         true,
		Optimization:        DefaultOptimization(),
	}
}

func NormalizeZRAMAlgorithm(algo string) string {
	a := strings.ToLower(strings.TrimSpace(algo))
	a = strings.ReplaceAll(a, "_", "-")
	for _, allowed := range AllowedZRAMAlgorithms {
		if a == allowed {
			return allowed
		}
	}
	return "lz4"
}

func (c *Config) Normalize() {
	if c.VRAMPool.Factor <= 0 && c.VRAMPool.Absolute == 0 {
		c.VRAMPool.Factor = 1.5
	}
	if c.VCPUPool.Factor <= 0 && c.VCPUPool.Cores <= 0 {
		c.VCPUPool.Factor = 2.0
	}
	c.ZRAM.Algorithm = NormalizeZRAMAlgorithm(c.ZRAM.Algorithm)
	if c.ZRAM.Priority <= 0 {
		c.ZRAM.Priority = 100
	}
	if c.HostReserveMB <= 0 {
		c.HostReserveMB = 512
	}
	if c.OptimizeIntervalSec <= 0 {
		c.OptimizeIntervalSec = 30
	}
	if c.ReclaimCooldownSec <= 0 {
		c.ReclaimCooldownSec = 60
	}
	if c.MaxPSIMem <= 0 {
		c.MaxPSIMem = 25
	}
	c.OptimizeInterval = time.Duration(c.OptimizeIntervalSec) * time.Second
	c.Enabled = Enabled()

	o := c.Optimization
	if o.Mode == "" {
		o.Mode = ModeBalanced
	}
	switch strings.ToLower(o.Mode) {
	case ModeBalanced, ModeAggressive, ModeMaxDensity, ModeCustom:
		o.Mode = strings.ToLower(o.Mode)
	case "maximum_density", "max-density":
		o.Mode = ModeMaxDensity
	default:
		o.Mode = ModeBalanced
	}
	if o.Advanced.Capabilities == nil {
		o.Advanced = DefaultAdvanced()
	} else {
		def := DefaultAdvanced()
		if o.Advanced.WorkloadProfile == "" {
			o.Advanced.WorkloadProfile = WorkloadGeneral
		}
		for id, cfg := range def.Capabilities {
			if _, ok := o.Advanced.Capabilities[id]; !ok {
				o.Advanced.Capabilities[id] = cfg
			}
		}
	}
	if o.Advanced.MaxOptimizerCPUPct <= 0 {
		o.Advanced.MaxOptimizerCPUPct = 5
	}
	if o.Advanced.MaxOptimizerRSSMB <= 0 {
		o.Advanced.MaxOptimizerRSSMB = 128
	}
	if o.Advanced.MaxScanPages <= 0 {
		o.Advanced.MaxScanPages = 1024
	}
	if o.Advanced.MinBenefitMB <= 0 {
		o.Advanced.MinBenefitMB = 16
	}
	if o.Advanced.SwappinessMin <= 0 {
		o.Advanced.SwappinessMin = 10
	}
	if o.Advanced.SwappinessMax <= 0 {
		o.Advanced.SwappinessMax = 60
	}
	// Safety: never allow unrestricted cross-tenant KSM by default path.
	if !o.Advanced.AllowKSM {
		o.Advanced.AllowKSMCrossTenant = false
	}
	if o.MaxReclaimMB <= 0 {
		o.MaxReclaimMB = 128
	}
	if o.MaxConcurrentReclaims <= 0 {
		o.MaxConcurrentReclaims = 2
	}
	if o.MinReclaimIntervalSec <= 0 {
		o.MinReclaimIntervalSec = 30
	}
	if o.VPSCooldownSec <= 0 {
		o.VPSCooldownSec = 120
	}
	if o.MaxPSIMem <= 0 {
		o.MaxPSIMem = c.MaxPSIMem
		if o.MaxPSIMem <= 0 {
			o.MaxPSIMem = 25
		}
	}
	if o.MaxPSICPU <= 0 {
		o.MaxPSICPU = 40
	}
	if o.MaxSwapActivity <= 0 {
		o.MaxSwapActivity = 50
	}
	if o.HostFreeSkipMB <= 0 {
		o.HostFreeSkipMB = 1024
	}
	if o.BackoffSec <= 0 {
		o.BackoffSec = 120
	}
	if o.DisabledVPS == nil {
		o.DisabledVPS = []string{}
	}
	// Align legacy OptimizeIntervalSec with optimization mode when not customized for opt engine.
	if c.OptimizeIntervalSec == 30 && o.IntervalSec == 0 {
		c.OptimizeIntervalSec = o.EffectiveIntervalSec()
		c.OptimizeInterval = time.Duration(c.OptimizeIntervalSec) * time.Second
	}
	c.Optimization = o
}

func ParseConfigJSON(b []byte) (Config, error) {
	c := DefaultConfig()
	if len(b) == 0 {
		c.Normalize()
		return c, nil
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, err
	}
	c.Normalize()
	return c, nil
}
