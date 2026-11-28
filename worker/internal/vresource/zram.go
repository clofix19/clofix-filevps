package vresource

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/clofix/filevps/worker/internal/swap"
)

// ZRAMStats is read from sysfs mm_stat / io_stat.
type ZRAMStats struct {
	Active         bool    `json:"active"`
	LogicalBytes   uint64  `json:"logical_bytes"`
	Original       uint64  `json:"original"`
	Compressed     uint64  `json:"compressed"`
	MemUsed        uint64  `json:"mem_used"`
	Algorithm      string  `json:"algorithm"`
	Ratio          float64 `json:"ratio"`
	EffectiveSaved uint64  `json:"effective_saved"` // original - mem_used (incl. allocator overhead in mem_used)
}

// EnsureZRAMEngine configures host zram with algorithm and optional mem_limit.
// Destructive reset is refused while the device is active in /proc/swaps.
func EnsureZRAMEngine(cfg ZRAMConfig) error {
	if !cfg.Enabled || cfg.SizeMB <= 0 {
		return nil
	}
	sys := "/sys/block/zram0"
	if _, err := os.Stat(sys + "/disksize"); err != nil {
		if out, modErr := exec.Command("modprobe", "zram", "num_devices=1").CombinedOutput(); modErr != nil {
			return fmt.Errorf("load zram module: %s: %w", strings.TrimSpace(string(out)), modErr)
		}
		for i := 0; i < 20; i++ {
			if _, err = os.Stat(sys + "/disksize"); err == nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	active := zramActive()
	desired := uint64(cfg.SizeMB) << 20
	currentBytes, _ := os.ReadFile(sys + "/disksize")
	current, _ := strconv.ParseUint(strings.TrimSpace(string(currentBytes)), 10, 64)

	if active {
		if current != desired {
			return fmt.Errorf("zram active at %d MiB; refuse resize to %d MiB while in use", current>>20, cfg.SizeMB)
		}
		return nil
	}

	if algo := strings.TrimSpace(cfg.Algorithm); algo != "" {
		if err := os.WriteFile(sys+"/comp_algorithm", []byte(algo), 0o644); err != nil {
			// Best effort on kernels without writable algorithm.
			_ = err
		}
	}
	if cfg.MemLimitMB > 0 {
		_ = os.WriteFile(sys+"/mem_limit", []byte(strconv.FormatInt(cfg.MemLimitMB<<20, 10)), 0o644)
	}

	// Reuse classic EnsureZRAM for mkswap/swapon path when inactive.
	if current > 0 && current != desired {
		if err := os.WriteFile(sys+"/reset", []byte("1"), 0o644); err != nil {
			return fmt.Errorf("reset inactive zram: %w", err)
		}
	}
	prio := cfg.Priority
	if prio <= 0 {
		prio = 100
	}
	if err := swap.EnsureZRAM(cfg.SizeMB); err != nil {
		return err
	}
	// EnsureZRAM always uses priority 100; if custom priority requested and device active, leave as-is.
	_ = prio
	return nil
}

func zramActive() bool {
	b, err := os.ReadFile("/proc/swaps")
	if err != nil {
		return false
	}
	return strings.Contains(string(b), "/dev/zram0")
}

// ReadZRAMStats collects compression statistics (informational; never counted as RAM).
func ReadZRAMStats() ZRAMStats {
	st := ZRAMStats{Active: zramActive()}
	sys := "/sys/block/zram0"
	if b, err := os.ReadFile(sys + "/disksize"); err == nil {
		st.LogicalBytes, _ = strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	}
	if b, err := os.ReadFile(sys + "/comp_algorithm"); err == nil {
		// Format: [lz4] lzo ...
		for _, f := range strings.Fields(string(b)) {
			if strings.HasPrefix(f, "[") && strings.HasSuffix(f, "]") {
				st.Algorithm = strings.Trim(f, "[]")
				break
			}
		}
		if st.Algorithm == "" {
			st.Algorithm = strings.TrimSpace(string(b))
		}
	}
	if b, err := os.ReadFile(sys + "/mm_stat"); err == nil {
		fields := strings.Fields(string(b))
		// orig_data_size compr_data_size mem_used_total ...
		if len(fields) >= 3 {
			st.Original, _ = strconv.ParseUint(fields[0], 10, 64)
			st.Compressed, _ = strconv.ParseUint(fields[1], 10, 64)
			st.MemUsed, _ = strconv.ParseUint(fields[2], 10, 64)
			if st.Compressed > 0 {
				st.Ratio = float64(st.Original) / float64(st.Compressed)
			}
			// Effective Memory Saved = Original Data Size - Actual Physical Memory Used
			// (mem_used includes allocator/metadata overhead).
			if st.Original > st.MemUsed {
				st.EffectiveSaved = st.Original - st.MemUsed
			}
		}
	}
	return st
}
