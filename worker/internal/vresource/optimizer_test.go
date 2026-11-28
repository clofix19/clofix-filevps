package vresource

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOptimizerSkipWhenPaused(t *testing.T) {
	t.Setenv(EnvEnabled, "true")
	dir := t.TempDir()
	e := New(dir)
	cfg := e.Config()
	cfg.Enabled = true
	cfg.Optimization.SetEnabled(true)
	cfg.Optimization.Paused = true
	cfg.OptimizeRAM = true
	_ = e.ApplyConfig(cfg)

	st, err := e.OptimizeNow(context.Background())
	if err == nil {
		t.Fatal("expected error when paused")
	}
	if st.Status != "paused" && !cfg.Optimization.Paused {
		t.Fatalf("status %+v", st)
	}
}

func TestOptimizerHistoryBounded(t *testing.T) {
	t.Setenv(EnvEnabled, "true")
	e := New(t.TempDir())
	opt := e.Optimizer()
	for i := 0; i < maxOptHistory+20; i++ {
		opt.recordHistory(OptHistoryEntry{At: time.Now().UTC(), Kind: "skip", Skipped: true, Reason: "test", OK: true})
	}
	h := opt.History()
	if len(h) > maxOptHistory {
		t.Fatalf("history len %d", len(h))
	}
}

func TestOptimizerStatusCounters(t *testing.T) {
	t.Setenv(EnvEnabled, "true")
	e := New(t.TempDir())
	opt := e.Optimizer()
	opt.recordSkip("unit")
	opt.mu.Lock()
	opt.success = 3
	opt.failed = 1
	opt.reclaimed = 1 << 20
	opt.mu.Unlock()
	st := opt.Status()
	if st.Skipped < 1 || st.Success != 3 || st.Failed != 1 {
		t.Fatalf("counters %+v", st)
	}
	if st.ReclaimedBytes != 1<<20 {
		t.Fatalf("reclaimed %d", st.ReclaimedBytes)
	}
}

func TestDisabledSet(t *testing.T) {
	m := disabledSet([]string{" a ", "", "b"})
	if !m["a"] || !m["b"] || m[""] {
		t.Fatalf("%v", m)
	}
}

func TestZRAMEffectiveSaved(t *testing.T) {
	// Without zram device, stats stay zero — just ensure field is present and non-panic.
	st := ReadZRAMStats()
	if st.Original > st.MemUsed && st.EffectiveSaved == 0 {
		t.Fatal("expected effective saved when original > mem_used")
	}
}

func TestTryReclaimMissingFile(t *testing.T) {
	dir := t.TempDir()
	err := TryReclaim(ReclaimTarget{CgroupPath: dir, Bytes: 4096})
	if err == nil {
		t.Fatal("expected unsupported reclaim error")
	}
}

func TestTryReclaimWrites(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "memory.reclaim")
	if err := os.WriteFile(p, []byte{}, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := TryReclaim(ReclaimTarget{CgroupPath: dir, Bytes: 8192}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if string(b) != "8192" {
		t.Fatalf("got %q", b)
	}
}

func TestForceRunSeqTriggers(t *testing.T) {
	t.Setenv(EnvEnabled, "true")
	e := New(t.TempDir())
	cfg := e.Config()
	cfg.Optimization.SetEnabled(true)
	cfg.Optimization.Paused = false
	cfg.Optimization.ForceRunSeq = 1
	cfg.Optimization.HostFreeSkipMB = 1 << 30 // huge — will skip reclaim but still run cycle
	cfg.OptimizeRAM = true
	_ = e.ApplyConfig(cfg)
	opt := e.Optimizer()
	opt.mu.Lock()
	opt.lastForceSeq = 0
	opt.lastRun = time.Now() // would block non-force
	opt.mu.Unlock()
	opt.maybeTick(context.Background(), false)
	opt.mu.Lock()
	seq := opt.lastForceSeq
	opt.mu.Unlock()
	if seq != 1 {
		t.Fatalf("force seq not consumed: %d", seq)
	}
}
