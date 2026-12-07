package advanced

import (
	"testing"

	pkg "github.com/clofix/filevps/worker/pkg/vresource"
)

func TestHostWideDefaultsSafe(t *testing.T) {
	adv := pkg.DefaultAdvanced()
	if adv.AllowKSM || adv.AllowDAMONReclaim || adv.AllowTHPHost || adv.AllowSwappinessHost {
		t.Fatal("host-wide dangerous allows must default false")
	}
	if adv.AllowKSMCrossTenant {
		t.Fatal("cross-tenant KSM must default false")
	}
	if adv.AllowIRQAffinity || adv.AllowCPUFreq {
		t.Fatal("IRQ/cpufreq must default false")
	}
	r := NewRegistry(adv)
	if r.Status(pkg.CapDAMONReclaim) == pkg.CapEnabled {
		t.Fatal("DAMON reclaim must not be ENABLED by default")
	}
}

func TestEfficiencyMethodologyPublished(t *testing.T) {
	if EfficiencyMethodology == "" {
		t.Fatal("methodology string required for UI/docs")
	}
	c := NewController(pkg.DefaultAdvanced())
	tel := c.Telemetry(pkg.DefaultAdvanced())
	if tel.EfficiencyMethod == "" {
		t.Fatal("telemetry must publish methodology")
	}
}
