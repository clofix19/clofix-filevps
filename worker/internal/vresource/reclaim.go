package vresource

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// ReclaimTarget describes a bounded memory.reclaim attempt for one cgroup.
type ReclaimTarget struct {
	CgroupPath string
	Bytes      uint64
}

// ReclaimHistory entry for admin overview.
type ReclaimEvent struct {
	At     time.Time `json:"at"`
	Path   string    `json:"path"`
	Bytes  uint64    `json:"bytes"`
	OK     bool      `json:"ok"`
	Error  string    `json:"error,omitempty"`
}

// TryReclaim writes to memory.reclaim when supported. Never calls drop_caches.
func TryReclaim(t ReclaimTarget) error {
	if t.Bytes == 0 || t.CgroupPath == "" {
		return nil
	}
	p := filepath.Join(t.CgroupPath, "memory.reclaim")
	if _, err := os.Stat(p); err != nil {
		return fmt.Errorf("memory.reclaim unsupported: %w", err)
	}
	return os.WriteFile(p, []byte(strconv.FormatUint(t.Bytes, 10)), 0o644)
}

// ReadMemPressure returns PSI some avg10 for a cgroup (or host /proc/pressure/memory).
func ReadMemPressure(cgroupPath string) (float64, error) {
	candidates := []string{
		filepath.Join(cgroupPath, "memory.pressure"),
		"/proc/pressure/memory",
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
			// some avg10=1.23 avg60=...
			for _, f := range strings.Fields(line) {
				if strings.HasPrefix(f, "avg10=") {
					v, err := strconv.ParseFloat(strings.TrimPrefix(f, "avg10="), 64)
					return v, err
				}
			}
		}
	}
	if last != nil {
		return 0, last
	}
	return 0, nil
}

// ReadMemoryCurrent reads memory.current from a cgroup directory.
func ReadMemoryCurrent(cgroupPath string) uint64 {
	b, err := os.ReadFile(filepath.Join(cgroupPath, "memory.current"))
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return n
}
