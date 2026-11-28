package scheduler

import (
	"testing"
	"time"
)

func TestClassicRejectsMemAvailable(t *testing.T) {
	cfg := DefaultConfig()
	c := Candidate{ID: "w1", Active: true, LastHeartbeat: time.Now(), Capacity: Capacity{
		RAMTotal: 8 << 30, MemAvailable: 100 << 20, HostReserve: 512 << 20, CPUCores: 4, DiskTotal: 100 << 30, DiskFree: 50 << 30, SwapTotal: 4 << 30, SwapFree: 4 << 30,
	}}
	r := Request{RAM: 2 << 30, CPU: 1, Disk: 1 << 30}
	if why := reject(c, r, cfg, time.Now()); why != "insufficient MemAvailable" {
		t.Fatalf("want MemAvailable reject, got %q", why)
	}
}

func TestVREModeUsesVirtualPool(t *testing.T) {
	cfg := DefaultConfig()
	cfg.VREMode = true
	cfg.MaxPSIMem = 50
	c := Candidate{ID: "w1", Active: true, LastHeartbeat: time.Now(), Capacity: Capacity{
		RAMTotal: 8 << 30, MemAvailable: 2 << 30, HostReserve: 512 << 20, CPUCores: 4,
		DiskTotal: 100 << 30, DiskFree: 50 << 30, SwapTotal: 8 << 30, SwapFree: 8 << 30,
		VREEnabled: true, VREVirtualRAM: 12 << 30, VREVirtualCPU: 8, VREAllocRAM: 0, VREAllocCPU: 0,
	}}
	r := Request{RAM: 2 << 30, CPU: 1, Disk: 1 << 30, Swap: 0}
	if why := reject(c, r, cfg, time.Now()); why != "" {
		t.Fatalf("expected eligible under VRE, got %q", why)
	}
	c.Capacity.VREAllocRAM = 11 << 30
	if why := reject(c, r, cfg, time.Now()); why != "VRE vRAM pool exhausted" {
		t.Fatalf("want vram exhausted, got %q", why)
	}
}
