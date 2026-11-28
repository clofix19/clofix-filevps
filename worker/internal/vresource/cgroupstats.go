package vresource

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// VPSMemStats is a snapshot of cgroup v2 memory accounting for one instance.
type VPSMemStats struct {
	ID              string
	Path            string
	Current         uint64
	SwapCurrent     uint64
	Anon            uint64
	File            uint64
	ActiveAnon      uint64
	InactiveAnon    uint64
	ActiveFile      uint64
	InactiveFile    uint64
	SlabReclaimable uint64
	WorkingSet      uint64 // active_anon + active_file (approx)
	Reclaimable     uint64 // inactive_file + slab_reclaimable (+ cold anon hint)
	OOMKill         uint64
	PGFault         uint64
	PGMajFault      uint64
}

// VPSCPUStats is a snapshot of cgroup v2 cpu accounting.
type VPSCPUStats struct {
	ID              string
	UsageUsec       uint64
	UserUsec        uint64
	SystemUsec      uint64
	NrThrottled     uint64
	ThrottledUsec   uint64
	PressureSome10  float64
}

func instanceCgroupPath(id string) string {
	return filepath.Join("/sys/fs/cgroup/clofix-filevps", id)
}

func readUintFile(path string) uint64 {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return n
}

func parseMemoryStat(path string) map[string]uint64 {
	out := map[string]uint64{}
	b, err := os.ReadFile(filepath.Join(path, "memory.stat"))
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		v, err := strconv.ParseUint(f[1], 10, 64)
		if err == nil {
			out[f[0]] = v
		}
	}
	return out
}

func parseMemoryEvents(path string) map[string]uint64 {
	out := map[string]uint64{}
	b, err := os.ReadFile(filepath.Join(path, "memory.events"))
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		v, err := strconv.ParseUint(f[1], 10, 64)
		if err == nil {
			out[f[0]] = v
		}
	}
	return out
}

func parseCPUStat(path string) map[string]uint64 {
	out := map[string]uint64{}
	b, err := os.ReadFile(filepath.Join(path, "cpu.stat"))
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		v, err := strconv.ParseUint(f[1], 10, 64)
		if err == nil {
			out[f[0]] = v
		}
	}
	return out
}

// CollectVPSMemStats reads cgroup memory files for an instance.
func CollectVPSMemStats(id string) VPSMemStats {
	p := instanceCgroupPath(id)
	st := parseMemoryStat(p)
	ev := parseMemoryEvents(p)
	s := VPSMemStats{
		ID:              id,
		Path:            p,
		Current:         readUintFile(filepath.Join(p, "memory.current")),
		SwapCurrent:     readUintFile(filepath.Join(p, "memory.swap.current")),
		Anon:            st["anon"],
		File:            st["file"],
		ActiveAnon:      st["active_anon"],
		InactiveAnon:    st["inactive_anon"],
		ActiveFile:      st["active_file"],
		InactiveFile:    st["inactive_file"],
		SlabReclaimable: st["slab_reclaimable"],
		PGFault:         st["pgfault"],
		PGMajFault:      st["pgmajfault"],
		OOMKill:         ev["oom_kill"],
	}
	s.WorkingSet = s.ActiveAnon + s.ActiveFile
	s.Reclaimable = s.InactiveFile + s.SlabReclaimable
	// Cold anon is only a soft hint — never reclaim more than inactive_anon/4 without pressure.
	s.Reclaimable += s.InactiveAnon / 4
	return s
}

// CollectVPSCPUStats reads cgroup cpu files for an instance.
func CollectVPSCPUStats(id string) VPSCPUStats {
	p := instanceCgroupPath(id)
	st := parseCPUStat(p)
	psi, _ := ReadMemPressure(p) // reuse PSI reader; for CPU use cpu.pressure
	cpuPSI, _ := readCPUPressure(p)
	_ = psi
	return VPSCPUStats{
		ID:             id,
		UsageUsec:      st["usage_usec"],
		UserUsec:       st["user_usec"],
		SystemUsec:     st["system_usec"],
		NrThrottled:    st["nr_throttled"],
		ThrottledUsec:  st["throttled_usec"],
		PressureSome10: cpuPSI,
	}
}

func readCPUPressure(cgroupPath string) (float64, error) {
	candidates := []string{
		filepath.Join(cgroupPath, "cpu.pressure"),
		"/proc/pressure/cpu",
	}
	var last error
	for _, p := range candidates {
		b, err := os.ReadFile(p)
		if err != nil {
			last = err
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			if !strings.HasPrefix(line, "some") {
				continue
			}
			for _, f := range strings.Fields(line) {
				if strings.HasPrefix(f, "avg10=") {
					v, err := strconv.ParseFloat(strings.TrimPrefix(f, "avg10="), 64)
					return v, err
				}
			}
		}
	}
	return 0, last
}

func readMemAvailable() uint64 {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "MemAvailable:") {
			f := strings.Fields(line)
			if len(f) >= 2 {
				kb, _ := strconv.ParseUint(f[1], 10, 64)
				return kb << 10
			}
		}
	}
	return 0
}
