package vresource

import (
	"testing"
)

func TestModeIntervalDefaults(t *testing.T) {
	if ModeIntervalSec(ModeBalanced) != 60 {
		t.Fatalf("balanced want 60")
	}
	if ModeIntervalSec(ModeAggressive) != 30 {
		t.Fatalf("aggressive want 30")
	}
	if ModeIntervalSec(ModeMaxDensity) != 10 {
		t.Fatalf("max_density want 10")
	}
	if ModeIntervalSec("maximum_density") != 10 {
		t.Fatalf("alias want 10")
	}
}

func TestEffectiveIntervalOverride(t *testing.T) {
	o := DefaultOptimization()
	o.Mode = ModeBalanced
	if o.EffectiveIntervalSec() != 60 {
		t.Fatalf("got %d", o.EffectiveIntervalSec())
	}
	o.IntervalSec = 15
	if o.EffectiveIntervalSec() != 15 {
		t.Fatalf("override got %d", o.EffectiveIntervalSec())
	}
}

func TestReclaimTargetByMode(t *testing.T) {
	o := DefaultOptimization()
	o.MaxReclaimMB = 128
	o.Mode = ModeBalanced
	if o.ReclaimTargetMB() != 64 {
		t.Fatalf("balanced target %d", o.ReclaimTargetMB())
	}
	o.Mode = ModeAggressive
	if o.ReclaimTargetMB() != 128 {
		t.Fatalf("aggressive target %d", o.ReclaimTargetMB())
	}
	o.Mode = ModeMaxDensity
	if o.ReclaimTargetMB() != 256 {
		t.Fatalf("max_density target %d", o.ReclaimTargetMB())
	}
}

func TestNormalizeOptimization(t *testing.T) {
	t.Setenv(EnvEnabled, "true")
	c := DefaultConfig()
	c.Optimization.Mode = "MAX-DENSITY"
	c.Optimization.MaxReclaimMB = 0
	c.Normalize()
	if c.Optimization.Mode != ModeMaxDensity {
		t.Fatalf("mode %q", c.Optimization.Mode)
	}
	if c.Optimization.MaxReclaimMB != 128 {
		t.Fatalf("max reclaim %d", c.Optimization.MaxReclaimMB)
	}
}

func TestCustomModeAndAdvancedDefaults(t *testing.T) {
	t.Setenv(EnvEnabled, "true")
	c := DefaultConfig()
	c.Optimization.Mode = ModeCustom
	c.Optimization.IntervalSec = 12
	c.Normalize()
	if c.Optimization.Mode != ModeCustom {
		t.Fatalf("mode %q", c.Optimization.Mode)
	}
	if c.Optimization.EffectiveIntervalSec() != 12 {
		t.Fatalf("custom interval %d", c.Optimization.EffectiveIntervalSec())
	}
	if !c.Optimization.Advanced.Enabled {
		t.Fatal("advanced should default enabled")
	}
	if c.Optimization.Advanced.AllowKSMCrossTenant {
		t.Fatal("cross-tenant KSM must default false")
	}
	if len(c.Optimization.Advanced.Capabilities) != len(AllAdvancedCapabilityIDs) {
		t.Fatalf("caps %d want %d", len(c.Optimization.Advanced.Capabilities), len(AllAdvancedCapabilityIDs))
	}
	// AllowKSM false forces cross-tenant false even if set
	c.Optimization.Advanced.AllowKSM = false
	c.Optimization.Advanced.AllowKSMCrossTenant = true
	c.Normalize()
	if c.Optimization.Advanced.AllowKSMCrossTenant {
		t.Fatal("cross-tenant must clear when AllowKSM false")
	}
}

func TestOptimizationEnabledDefaultsTrue(t *testing.T) {
	c, err := ParseConfigJSON([]byte(`{"optimize_ram":true}`))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Optimization.IsEnabled() {
		t.Fatal("missing optimization.enabled must default on")
	}
	c2, err := ParseConfigJSON([]byte(`{"optimization":{"enabled":false,"paused":false,"mode":"balanced"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if c2.Optimization.IsEnabled() {
		t.Fatal("explicit false must stay off")
	}
}
