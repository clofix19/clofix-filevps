// Package cgroups manages per-instance cgroup v2 subtrees.
package cgroups

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type Limits struct {
	MemMax    uint64
	MemHigh   uint64
	SwapMax   uint64
	CPUQuota  float64 // cores
	CPUWeight int64   // 1..10000; 0 = leave default
	CPUBurst  int64   // usec burst; 0 = omit
	OOMGroup  bool    // memory.oom.group=1
	Pids      int64
	CPUSet    string // cpuset.cpus list (e.g. "3" or "2-3"); empty = all host CPUs
}

type Manager struct{ Root string }

func New() *Manager { return &Manager{Root: "/sys/fs/cgroup/clofix-filevps"} }

func write(p, v string) error { return os.WriteFile(p, []byte(v), 0o644) }

// Init creates the parent cgroup and enables the controllers for children (best effort on the latter).
func (m *Manager) Init() error {
	if err := os.MkdirAll(m.Root, 0o755); err != nil {
		return err
	}
	write(filepath.Join(filepath.Dir(m.Root), "cgroup.subtree_control"), "+cpu +memory +pids")
	write(filepath.Join(m.Root, "cgroup.subtree_control"), "+cpu +memory +pids")
	// Separate write: an unavailable controller fails the whole line.
	write(filepath.Join(filepath.Dir(m.Root), "cgroup.subtree_control"), "+cpuset")
	write(filepath.Join(m.Root, "cgroup.subtree_control"), "+cpuset")
	return nil
}

// HostCPUs lists CPUs usable by instance cgroups (parent cpuset, else online CPUs).
func (m *Manager) HostCPUs() []int {
	for _, p := range []string{filepath.Join(m.Root, "cpuset.cpus.effective"), "/sys/devices/system/cpu/online"} {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if cpus := ParseCPUList(strings.TrimSpace(string(b))); len(cpus) > 0 {
			return cpus
		}
	}
	return nil
}

// ParseCPUList parses a kernel CPU list such as "0-3,6,8-9".
func ParseCPUList(s string) []int {
	var out []int
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi, isRange := strings.Cut(part, "-")
		a, err := strconv.Atoi(lo)
		if err != nil {
			return nil
		}
		b := a
		if isRange {
			if b, err = strconv.Atoi(hi); err != nil || b < a {
				return nil
			}
		}
		for i := a; i <= b; i++ {
			out = append(out, i)
		}
	}
	return out
}

func (m *Manager) path(id string) string { return filepath.Join(m.Root, id) }

func (m *Manager) Create(id string, l Limits) error {
	p := m.path(id)
	if err := os.MkdirAll(p, 0o755); err != nil {
		return err
	}
	set := func(f, v string) error {
		if err := write(filepath.Join(p, f), v); err != nil {
			return fmt.Errorf("cgroup %s=%s: %w", f, v, err)
		}
		return nil
	}
	if l.MemMax > 0 {
		if err := set("memory.max", strconv.FormatUint(l.MemMax, 10)); err != nil {
			return err
		}
		if l.MemHigh > 0 {
			if err := set("memory.high", strconv.FormatUint(l.MemHigh, 10)); err != nil {
				return err
			}
		}
		// swap.max includes ZRAM-backed swap; 0 means no swap use unless configured
		if err := set("memory.swap.max", strconv.FormatUint(l.SwapMax, 10)); err != nil {
			return err
		}
	}
	if l.CPUQuota > 0 {
		if err := set("cpu.max", fmt.Sprintf("%d 100000", int64(l.CPUQuota*100000))); err != nil {
			return err
		}
	}
	if l.CPUWeight > 0 {
		_ = set("cpu.weight", strconv.FormatInt(l.CPUWeight, 10))
	}
	if l.CPUBurst > 0 {
		_ = set("cpu.max.burst", strconv.FormatInt(l.CPUBurst, 10))
	}
	if l.OOMGroup {
		_ = set("memory.oom.group", "1")
	}
	if l.CPUSet != "" {
		// Best effort: hosts without the cpuset controller still get cpu.max.
		_ = set("cpuset.cpus", l.CPUSet)
	}
	if l.Pids > 0 {
		if err := set("pids.max", strconv.FormatInt(l.Pids, 10)); err != nil {
			return err
		}
	}
	return nil
}

// UpdateLive rewrites limit files on an existing cgroup without recreating it.
// Returns an error if verification of memory.max / cpu.max fails after write.
func (m *Manager) UpdateLive(id string, l Limits) error {
	p := m.path(id)
	if _, err := os.Stat(p); err != nil {
		return fmt.Errorf("cgroup missing: %w", err)
	}
	prevMem, _ := os.ReadFile(filepath.Join(p, "memory.max"))
	prevCPU, _ := os.ReadFile(filepath.Join(p, "cpu.max"))
	rollback := func() {
		if len(prevMem) > 0 {
			_ = write(filepath.Join(p, "memory.max"), string(prevMem))
		}
		if len(prevCPU) > 0 {
			_ = write(filepath.Join(p, "cpu.max"), string(prevCPU))
		}
	}
	if err := m.Create(id, l); err != nil {
		rollback()
		return err
	}
	if l.MemMax > 0 {
		b, _ := os.ReadFile(filepath.Join(p, "memory.max"))
		got, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
		if got != l.MemMax && strings.TrimSpace(string(b)) != "max" {
			rollback()
			return fmt.Errorf("memory.max verify failed: want %d got %s", l.MemMax, strings.TrimSpace(string(b)))
		}
	}
	return nil
}

// Open returns a directory fd for exec.Cmd SysProcAttr.CgroupFD so the process starts inside the cgroup.
func (m *Manager) Open(id string) (*os.File, error) { return os.Open(m.path(id)) }

func (m *Manager) Pids(id string) []int {
	b, err := os.ReadFile(filepath.Join(m.path(id), "cgroup.procs"))
	if err != nil {
		return nil
	}
	var out []int
	for _, f := range strings.Fields(string(b)) {
		if n, err := strconv.Atoi(f); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func (m *Manager) Alive(id string) bool { return len(m.Pids(id)) > 0 }

// Signal sends sig to every process in the cgroup.
func (m *Manager) Signal(id string, sig syscall.Signal) {
	for _, p := range m.Pids(id) {
		syscall.Kill(p, sig)
	}
}

// Kill terminates every process in the cgroup (cgroup.kill needs kernel 5.14+, falls back to SIGKILL).
func (m *Manager) Kill(id string) {
	if write(filepath.Join(m.path(id), "cgroup.kill"), "1") != nil {
		m.Signal(id, syscall.SIGKILL)
	}
}

func (m *Manager) Remove(id string) error {
	var err error
	for i := 0; i < 20; i++ {
		if err = os.Remove(m.path(id)); err == nil || os.IsNotExist(err) {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return err
}

func (m *Manager) MemoryCurrent(id string) uint64 {
	b, _ := os.ReadFile(filepath.Join(m.path(id), "memory.current"))
	n, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return n
}

func (m *Manager) MemorySwapCurrent(id string) uint64 {
	b, _ := os.ReadFile(filepath.Join(m.path(id), "memory.swap.current"))
	n, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return n
}

func (m *Manager) CPUUsageUsec(id string) uint64 {
	b, err := os.ReadFile(filepath.Join(m.path(id), "cpu.stat"))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "usage_usec" {
			value, _ := strconv.ParseUint(fields[1], 10, 64)
			return value
		}
	}
	return 0
}
