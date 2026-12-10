package vresource

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// GuestVisInput describes configured limits plus live cgroup samples for guest views.
type GuestVisInput struct {
	RAMMB       int64
	SwapMB      int64
	VCPUs       float64
	ActualBytes uint64
	// Optional cgroup memory.stat fields (bytes). Zero when unavailable.
	ActiveAnon   uint64
	InactiveAnon uint64
	ActiveFile   uint64
	InactiveFile uint64
	File         uint64
	Anon         uint64
	SwapCurrent  uint64
	// Optional cgroup cpu.stat (usec).
	UsageUsec  uint64
	UserUsec   uint64
	SystemUsec uint64
}

// GuestVisPaths are host-side files/dirs bind-mounted into the guest.
type GuestVisPaths struct {
	Meminfo string
	CPUInfo string
	Stat    string
	CPUSys  string // directory bound over /sys/devices/system/cpu
}

func vcpuCount(vcpus float64) int {
	n := int(vcpus)
	if n < 1 {
		n = 1
	}
	if vcpus > float64(n) {
		n++
	}
	return n
}

// WriteGuestVisibility writes ProcFS/SysFS views from configured limits + live cgroup stats.
// Totals always match configured vRAM/vCPU; used/free/active fields track real cgroup consumption.
func WriteGuestVisibility(paths GuestVisPaths, in GuestVisInput) error {
	if err := WriteGuestMeminfoDetailed(paths.Meminfo, in); err != nil {
		return err
	}
	if err := WriteGuestCPUInfo(paths.CPUInfo, in.VCPUs); err != nil {
		return err
	}
	if paths.Stat != "" {
		if err := WriteGuestStat(paths.Stat, in); err != nil {
			return err
		}
	}
	if paths.CPUSys != "" {
		if err := WriteGuestCPUSysfs(paths.CPUSys, in.VCPUs); err != nil {
			return err
		}
	}
	return nil
}

// WriteGuestMeminfo writes a synthetic /proc/meminfo body (compat wrapper).
func WriteGuestMeminfo(path string, ramMB, swapMB int64, actualBytes uint64) error {
	return WriteGuestMeminfoDetailed(path, GuestVisInput{
		RAMMB: ramMB, SwapMB: swapMB, ActualBytes: actualBytes,
	})
}

// WriteGuestMeminfoDetailed writes /proc/meminfo with cgroup-backed working-set fields.
func WriteGuestMeminfoDetailed(path string, in GuestVisInput) error {
	kb := in.RAMMB << 10
	if kb <= 0 {
		kb = 256 << 10
	}
	swapKB := in.SwapMB << 10
	usedKB := int64(in.ActualBytes >> 10)
	if usedKB < 0 {
		usedKB = 0
	}
	freeKB := kb - usedKB
	if freeKB < 0 {
		freeKB = 0
	}
	activeAnon := int64(in.ActiveAnon >> 10)
	inactiveAnon := int64(in.InactiveAnon >> 10)
	activeFile := int64(in.ActiveFile >> 10)
	inactiveFile := int64(in.InactiveFile >> 10)
	cached := int64(in.File >> 10)
	anon := int64(in.Anon >> 10)
	if cached == 0 && (activeFile > 0 || inactiveFile > 0) {
		cached = activeFile + inactiveFile
	}
	if anon == 0 && (activeAnon > 0 || inactiveAnon > 0) {
		anon = activeAnon + inactiveAnon
	}
	// When detailed stats are missing, keep a conservative free/available view.
	buffers := int64(0)
	swapFree := swapKB - int64(in.SwapCurrent>>10)
	if swapFree < 0 {
		swapFree = 0
	}
	if swapFree > swapKB {
		swapFree = swapKB
	}
	avail := freeKB + inactiveFile + buffers
	if avail > kb {
		avail = kb
	}
	body := fmt.Sprintf(`MemTotal:       %d kB
MemFree:        %d kB
MemAvailable:   %d kB
Buffers:        %d kB
Cached:         %d kB
SwapCached:           0 kB
Active:         %d kB
Inactive:       %d kB
Active(anon):   %d kB
Inactive(anon): %d kB
Active(file):   %d kB
Inactive(file): %d kB
Unevictable:          0 kB
Mlocked:              0 kB
SwapTotal:      %d kB
SwapFree:       %d kB
Dirty:                0 kB
Writeback:            0 kB
AnonPages:      %d kB
Mapped:               0 kB
Shmem:                0 kB
KReclaimable:         0 kB
Slab:                 0 kB
SReclaimable:         0 kB
SUnreclaim:           0 kB
KernelStack:          0 kB
PageTables:           0 kB
NFS_Unstable:         0 kB
Bounce:               0 kB
WritebackTmp:         0 kB
CommitLimit:    %d kB
Committed_AS:   %d kB
VmallocTotal:   %d kB
VmallocUsed:          0 kB
VmallocChunk:         0 kB
Percpu:               0 kB
HardwareCorrupted:    0 kB
AnonHugePages:        0 kB
ShmemHugePages:       0 kB
ShmemPmdMapped:       0 kB
FileHugePages:        0 kB
FilePmdMapped:        0 kB
HugePages_Total:      0
HugePages_Free:       0
HugePages_Rsvd:       0
HugePages_Surp:       0
Hugepagesize:      2048 kB
Hugetlb:              0 kB
DirectMap4k:          0 kB
DirectMap2M:          0 kB
DirectMap1G:          0 kB
`, kb, freeKB, avail, buffers, cached,
		activeAnon+activeFile, inactiveAnon+inactiveFile,
		activeAnon, inactiveAnon, activeFile, inactiveFile,
		swapKB, swapFree, anon, kb+swapKB, usedKB, kb)
	return writeFileInPlace(path, []byte(body), 0o644)
}

// WriteGuestCPUInfo writes /proc/cpuinfo with one processor block per vCPU.
func WriteGuestCPUInfo(path string, vcpus float64) error {
	n := vcpuCount(vcpus)
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "processor\t: %d\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 85\nmodel name\t: CloFix Virtual CPU\nstepping\t: 4\nmicrocode\t: 0x1\ncpu MHz\t\t: 2400.000\ncache size\t: 16384 KB\nphysical id\t: 0\nsiblings\t: %d\ncore id\t\t: %d\ncpu cores\t: %d\napicid\t\t: %d\ninitial apicid\t: %d\nfpu\t\t: yes\nfpu_exception\t: yes\ncpuid level\t: 13\nwp\t\t: yes\nflags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx pdpe1gb rdtscp lm constant_tsc rep_good nopl cpuid pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch cpuid_fault ssbd ibrs ibpb stibp fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid mpx rdseed adx smap clflushopt xsaveopt xsavec xgetbv1 xsaves arat\nbogomips\t: 4800.00\nclflush size\t: 64\ncache_alignment\t: 64\naddress sizes\t: 46 bits physical, 48 bits virtual\npower management:\n\n",
			i, n, i, n, i, i)
	}
	return writeFileInPlace(path, []byte(b.String()), 0o644)
}

// WriteGuestStat writes /proc/stat with cpu lines sized to vCPU count.
// Times are derived from cgroup cpu.stat (usec → USER_HZ jiffies, USER_HZ=100).
func WriteGuestStat(path string, in GuestVisInput) error {
	n := vcpuCount(in.VCPUs)
	userJ := in.UserUsec / 10000
	sysJ := in.SystemUsec / 10000
	totalJ := in.UsageUsec / 10000
	if totalJ < userJ+sysJ {
		totalJ = userJ + sysJ
	}
	idleJ := uint64(0)
	if totalJ > userJ+sysJ {
		// Leave a non-zero idle so top/htop don't show 100% forever when quiet.
		idleJ = 100 * uint64(n)
	} else {
		idleJ = 100 * uint64(n)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "cpu  %d 0 %d %d 0 0 0 0 0 0\n", userJ, sysJ, idleJ)
	// Split roughly evenly across logical CPUs for per-cpu lines.
	perUser := userJ / uint64(n)
	perSys := sysJ / uint64(n)
	perIdle := idleJ / uint64(n)
	remU, remS, remI := userJ-perUser*uint64(n), sysJ-perSys*uint64(n), idleJ-perIdle*uint64(n)
	for i := 0; i < n; i++ {
		u, s, id := perUser, perSys, perIdle
		if i == 0 {
			u += remU
			s += remS
			id += remI
		}
		fmt.Fprintf(&b, "cpu%d %d 0 %d %d 0 0 0 0 0 0\n", i, u, s, id)
	}
	b.WriteString("intr 0\nctxt 0\nbtime 0\nprocesses 0\nprocs_running 1\nprocs_blocked 0\nsoftirq 0\n")
	return writeFileInPlace(path, []byte(b.String()), 0o644)
}

// WriteGuestCPUSysfs creates a /sys/devices/system/cpu tree for nproc/lscpu.
func WriteGuestCPUSysfs(dir string, vcpus float64) error {
	n := vcpuCount(vcpus)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	online := formatCPUList(n)
	files := map[string]string{
		"online":     online,
		"possible":   online,
		"present":    online,
		"kernel_max": strconv.Itoa(n - 1),
	}
	for name, body := range files {
		if err := writeFileAtomic(filepath.Join(dir, name), []byte(body+"\n"), 0o644); err != nil {
			return err
		}
	}
	// Remove stale cpuN dirs beyond current count.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "cpu") || name == "cpufreq" || name == "cpu_capacity" {
			continue
		}
		idx, err := strconv.Atoi(strings.TrimPrefix(name, "cpu"))
		if err != nil {
			continue
		}
		if idx >= n {
			_ = os.RemoveAll(filepath.Join(dir, name))
		}
	}
	for i := 0; i < n; i++ {
		cpuDir := filepath.Join(dir, fmt.Sprintf("cpu%d", i))
		topo := filepath.Join(cpuDir, "topology")
		if err := os.MkdirAll(topo, 0o755); err != nil {
			return err
		}
		_ = writeFileAtomic(filepath.Join(cpuDir, "online"), []byte("1\n"), 0o644)
		_ = writeFileAtomic(filepath.Join(topo, "core_id"), []byte(strconv.Itoa(i)+"\n"), 0o644)
		_ = writeFileAtomic(filepath.Join(topo, "physical_package_id"), []byte("0\n"), 0o644)
		_ = writeFileAtomic(filepath.Join(topo, "core_siblings_list"), []byte(online+"\n"), 0o644)
		_ = writeFileAtomic(filepath.Join(topo, "thread_siblings_list"), []byte(strconv.Itoa(i)+"\n"), 0o644)
		_ = writeFileAtomic(filepath.Join(topo, "core_cpus_list"), []byte(strconv.Itoa(i)+"\n"), 0o644)
		_ = writeFileAtomic(filepath.Join(topo, "package_cpus_list"), []byte(online+"\n"), 0o644)
	}
	return nil
}

func formatCPUList(n int) string {
	if n <= 1 {
		return "0"
	}
	return fmt.Sprintf("0-%d", n-1)
}

func writeFileAtomic(path string, body []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, body, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// writeFileInPlace rewrites an existing file's inode. Files bind-mounted into a
// guest (/proc/meminfo etc.) pin the original inode, so a rename never reaches it.
func writeFileInPlace(path string, body []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, mode)
	if os.IsNotExist(err) {
		return writeFileAtomic(path, body, mode)
	}
	if err != nil {
		return err
	}
	if _, err := f.Write(body); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
