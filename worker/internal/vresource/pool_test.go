package vresource

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPoolAllocateAndExhaust(t *testing.T) {
	p := NewPool()
	p.SetPhysical(8<<30, 4, 512<<20)
	if err := p.ApplyFactors(2, 2, 0, 0); err != nil {
		t.Fatal(err)
	}
	snap := p.Snapshot()
	if snap.VirtualRAM == 0 || snap.VirtualCPU == 0 {
		t.Fatalf("expected non-zero virtual pools: %+v", snap)
	}
	if err := p.Allocate("a", 1<<30, 1); err != nil {
		t.Fatal(err)
	}
	if err := p.Allocate("b", snap.VirtualRAM, 1); !errors.Is(err, ErrPoolExhausted) {
		t.Fatalf("want pool exhausted, got %v", err)
	}
	p.Release("a")
	if err := p.Allocate("b", 1<<30, 1); err != nil {
		t.Fatal(err)
	}
}

func TestPoolShrinkRejected(t *testing.T) {
	p := NewPool()
	p.SetPhysical(4<<30, 2, 0)
	_ = p.ResizeVirtual(4<<30, 4)
	_ = p.Allocate("x", 2<<30, 1)
	if err := p.ResizeVirtual(1<<30, 4); !errors.Is(err, ErrPoolShrink) {
		t.Fatalf("want shrink error, got %v", err)
	}
}

func TestGuestMeminfoReflectsUsage(t *testing.T) {
	path := t.TempDir() + "/meminfo"
	if err := WriteGuestMeminfo(path, 1024, 512, 256<<20); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "MemTotal:") || !strings.Contains(s, "SwapTotal:") {
		t.Fatalf("unexpected meminfo: %s", s)
	}
}

func TestWriteGuestCPUInfo(t *testing.T) {
	path := t.TempDir() + "/cpuinfo"
	if err := WriteGuestCPUInfo(path, 2); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "processor\t: 0") || !strings.Contains(s, "processor\t: 1") {
		t.Fatalf("cpuinfo missing processors: %s", s)
	}
}

func TestWriteGuestVisibility(t *testing.T) {
	dir := t.TempDir()
	paths := GuestVisPaths{
		Meminfo: filepath.Join(dir, "meminfo"),
		CPUInfo: filepath.Join(dir, "cpuinfo"),
		Stat:    filepath.Join(dir, "stat"),
		CPUSys:  filepath.Join(dir, "cpu"),
	}
	err := WriteGuestVisibility(paths, GuestVisInput{
		RAMMB: 1024, SwapMB: 512, VCPUs: 2,
		ActualBytes: 128 << 20, ActiveAnon: 64 << 20, InactiveFile: 16 << 20,
		UsageUsec: 500000, UserUsec: 300000, SystemUsec: 200000,
	})
	if err != nil {
		t.Fatal(err)
	}
	mem, _ := os.ReadFile(paths.Meminfo)
	if !strings.Contains(string(mem), "MemTotal:") || !strings.Contains(string(mem), "Active(anon):") {
		t.Fatalf("meminfo: %s", mem)
	}
	st, _ := os.ReadFile(paths.Stat)
	if !strings.Contains(string(st), "cpu  ") || !strings.Contains(string(st), "cpu0 ") || !strings.Contains(string(st), "cpu1 ") {
		t.Fatalf("stat: %s", st)
	}
	online, err := os.ReadFile(filepath.Join(paths.CPUSys, "online"))
	if err != nil || strings.TrimSpace(string(online)) != "0-1" {
		t.Fatalf("online: %q %v", online, err)
	}
	if _, err := os.Stat(filepath.Join(paths.CPUSys, "cpu0", "topology", "core_id")); err != nil {
		t.Fatal(err)
	}
}
