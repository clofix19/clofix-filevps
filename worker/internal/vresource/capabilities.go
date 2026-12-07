package vresource

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/clofix/filevps/worker/internal/vresource/advanced"
)

// Capabilities reports host kernel features relevant to VRE (legacy + advanced probes).
type Capabilities struct {
	CgroupV2         bool `json:"cgroup_v2"`
	CPUController    bool `json:"cpu_controller"`
	MemoryController bool `json:"memory_controller"`
	PSI              bool `json:"psi"`
	MemoryReclaim    bool `json:"memory_reclaim"`
	MemoryHigh       bool `json:"memory_high"`
	OOMGroup         bool `json:"oom_group"`
	CPUWeight        bool `json:"cpu_weight"`
	CPUBurst         bool `json:"cpu_burst"`
	ZRAM             bool `json:"zram"`
	ZRAMAlgorithm    bool `json:"zram_algorithm"`
	ZRAMMemLimit     bool `json:"zram_mem_limit"`
	Swap             bool `json:"swap"`

	// Advanced V2 kernel probes (honest; never claimed without success).
	Advanced advanced.KernelFeatures `json:"advanced"`
}

// ProbeCapabilities inspects sysfs/proc (best effort; never fails hard).
func ProbeCapabilities() Capabilities {
	var c Capabilities
	if st, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err == nil && !st.IsDir() {
		c.CgroupV2 = true
		b, _ := os.ReadFile("/sys/fs/cgroup/cgroup.controllers")
		fields := strings.Fields(string(b))
		for _, f := range fields {
			switch f {
			case "cpu":
				c.CPUController = true
			case "memory":
				c.MemoryController = true
			}
		}
	}
	if _, err := os.Stat("/proc/pressure/memory"); err == nil {
		c.PSI = true
	}
	root := "/sys/fs/cgroup"
	if _, err := os.Stat(filepath.Join(root, "memory.reclaim")); err == nil {
		c.MemoryReclaim = true
	}
	if _, err := os.Stat(filepath.Join(root, "memory.high")); err == nil {
		c.MemoryHigh = true
	}
	if _, err := os.Stat(filepath.Join(root, "memory.oom.group")); err == nil {
		c.OOMGroup = true
	}
	if _, err := os.Stat(filepath.Join(root, "cpu.weight")); err == nil {
		c.CPUWeight = true
	}
	if _, err := os.Stat(filepath.Join(root, "cpu.max.burst")); err == nil {
		c.CPUBurst = true
	}
	if _, err := os.Stat("/sys/block/zram0"); err == nil {
		c.ZRAM = true
		if _, err := os.Stat("/sys/block/zram0/comp_algorithm"); err == nil {
			c.ZRAMAlgorithm = true
		}
		if _, err := os.Stat("/sys/block/zram0/mem_limit"); err == nil {
			c.ZRAMMemLimit = true
		}
	} else if _, err := os.Stat("/lib/modules"); err == nil {
		c.ZRAM = true
	}
	if b, err := os.ReadFile("/proc/swaps"); err == nil && len(b) > 0 {
		c.Swap = true
	}
	c.Advanced = advanced.ProbeKernel()
	return c
}
