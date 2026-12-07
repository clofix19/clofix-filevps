package advanced

import (
	"os"
	"path/filepath"
	"testing"

	pkg "github.com/clofix/filevps/worker/pkg/vresource"
)

func TestProbeKernelFakeSysfs(t *testing.T) {
	root := t.TempDir()
	mustMk := func(parts ...string) string {
		p := filepath.Join(append([]string{root}, parts...)...)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write := func(rel, body string) {
		p := mustMk(rel)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("proc/version", "Linux version 6.1.0 test")
	write("sys/kernel/mm/ksm/run", "0\n")
	write("sys/kernel/mm/ksm/pages_shared", "10\n")
	write("sys/kernel/mm/lru_gen/enabled", "0x0007\n")
	write("sys/kernel/mm/transparent_hugepage/enabled", "[always] madvise never\n")
	write("proc/buddyinfo", "Node 0, zone DMA 1 2 3 4 5\n")
	write("proc/sys/vm/swappiness", "60\n")
	write("proc/sys/vm/compact_memory", "0\n")
	write("sys/fs/cgroup/memory.stat", "workingset_refault_anon 100\nworkingset_refault_file 50\n")
	write("sys/devices/system/node/node0/cpulist", "0\n")
	write("sys/devices/system/cpu/smt/active", "0\n")
	write("sys/block/zram0/recomp_algorithm", "[zstd] lz4\n")
	write("sys/block/zram0/recompress", "")
	write("sys/block/zram0/idle", "")
	write("sys/block/zram0/compact", "")
	write("sys/block/zram0/mm_stat", "1000 500 600 0 0 0\n")

	old := SysRoot
	SysRoot = root
	defer func() { SysRoot = old }()

	f := ProbeKernel()
	if !f.KSM {
		t.Fatal("expected KSM")
	}
	if !f.MGLRU {
		t.Fatal("expected MGLRU")
	}
	if !f.THP {
		t.Fatal("expected THP")
	}
	if !f.WorkingsetStat {
		t.Fatal("expected workingset stat")
	}
	if !f.ZRAMRecompress || !f.ZRAMMultiComp {
		t.Fatalf("expected zram recomp features: %+v", f)
	}
	if f.NUMANodes < 1 {
		t.Fatal("numa nodes")
	}
}

func TestResolveCapNeverClaimsWithoutProbe(t *testing.T) {
	root := t.TempDir()
	old := SysRoot
	SysRoot = root // empty — almost everything unsupported
	defer func() { SysRoot = old }()

	adv := pkg.DefaultAdvanced()
	adv.AllowKSM = true
	r := NewRegistry(adv)
	ksm := r.Status(pkg.CapKSM)
	if ksm != pkg.CapUnsupported {
		t.Fatalf("KSM without sysfs must be UNSUPPORTED, got %s", ksm)
	}
	// Software policy always supported
	if r.Status(pkg.CapEfficiencyScore) == pkg.CapUnsupported {
		t.Fatal("efficiency score should be supported")
	}
}

func TestKSMDisabledByDefault(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "sys/kernel/mm/ksm")
	_ = os.MkdirAll(p, 0o755)
	_ = os.WriteFile(filepath.Join(p, "run"), []byte("0\n"), 0o644)
	old := SysRoot
	SysRoot = root
	defer func() { SysRoot = old }()

	adv := pkg.DefaultAdvanced()
	r := NewRegistry(adv)
	if r.Status(pkg.CapKSM) != pkg.CapDisabled {
		t.Fatalf("KSM default status want DISABLED got %s", r.Status(pkg.CapKSM))
	}
}
