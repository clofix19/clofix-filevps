package vresource

import (
	"fmt"
	"os"
	"strings"
)

// WriteGuestMeminfo writes a synthetic /proc/meminfo body.
// When actualKB > 0, MemFree/MemAvailable reflect cgroup usage under the logical total.
func WriteGuestMeminfo(path string, ramMB, swapMB int64, actualBytes uint64) error {
	kb := ramMB << 10
	if kb <= 0 {
		kb = 256 << 10
	}
	swapKB := swapMB << 10
	usedKB := int64(actualBytes >> 10)
	freeKB := kb - usedKB
	if freeKB < 0 {
		freeKB = 0
	}
	body := fmt.Sprintf("MemTotal:       %d kB\nMemFree:        %d kB\nMemAvailable:   %d kB\nBuffers:              0 kB\nCached:               0 kB\nSwapCached:           0 kB\nSwapTotal:      %d kB\nSwapFree:       %d kB\n", kb, freeKB, freeKB, swapKB, swapKB)
	return os.WriteFile(path, []byte(body), 0o644)
}

// WriteGuestCPUInfo writes a synthetic /proc/cpuinfo with vCPU logical processors.
func WriteGuestCPUInfo(path string, vcpus float64) error {
	n := int(vcpus)
	if n < 1 {
		n = 1
	}
	if vcpus > float64(n) {
		n++
	}
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "processor\t: %d\nvendor_id\t: CloFixVRE\ncpu family\t: 6\nmodel\t\t: 1\nmodel name\t: CloFix Virtual CPU\nstepping\t: 1\ncpu MHz\t\t: 2000.000\ncache size\t: 512 KB\nphysical id\t: 0\nsiblings\t: %d\ncore id\t\t: %d\ncpu cores\t: %d\n\n", i, n, i, n)
	}
	return os.WriteFile(path, []byte(b.String()), 0o644)
}
