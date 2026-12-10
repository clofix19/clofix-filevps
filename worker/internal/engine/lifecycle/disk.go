package lifecycle

import (
	"fmt"
	"hash/fnv"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/clofix/filevps/worker/internal/vresource"
	"github.com/clofix/filevps/worker/pkg/proto"
)

// linuxkit ships 8 loop nodes. Extra mknod entries let losetup -f scale
// past that without changing the per-guest layer.img design.
const maxLoopDevs = 256

func ensureLoopNodes() {
	for i := 0; i < maxLoopDevs; i++ {
		path := "/dev/loop" + strconv.Itoa(i)
		if _, err := os.Stat(path); err == nil {
			continue
		}
		_ = exec.Command("mknod", path, "b", "7", strconv.Itoa(i)).Run()
	}
}

// reclaimOrphanLoops detaches CloFix layer/data images that are still attached
// after a worker crash/restart but are no longer mounted. Without this,
// Docker Desktop / nested workers exhaust /dev/loopN and Start fails with
// "failed to set up loop device: No such file or directory".
func reclaimOrphanLoops() {
	ensureLoopNodes()
	mounted := map[string]bool{}
	if raw, err := os.ReadFile("/proc/self/mounts"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 1 && strings.HasPrefix(fields[0], "/dev/loop") {
				mounted[fields[0]] = true
			}
		}
	}
	out, err := exec.Command("losetup", "-a").CombinedOutput()
	if err != nil {
		return
	}
	markers := []string{"/instances/", "/volume-images/", "/managed-apps/", "layer.img", "data.img"}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		dev, rest, ok := strings.Cut(line, ":")
		if !ok || !strings.HasPrefix(dev, "/dev/loop") || mounted[dev] {
			continue
		}
		ours := false
		for _, marker := range markers {
			if strings.Contains(rest, marker) {
				ours = true
				break
			}
		}
		if !ours {
			continue
		}
		_ = exec.Command("losetup", "-d", dev).Run()
	}
}

func mountLoopExt4(img, mnt, opts string) error {
	ensureLoopNodes()
	out, err := exec.Command("losetup", "-f", "--show", img).CombinedOutput()
	if err != nil {
		// One retry after reclaiming leaked attachments from prior crashes.
		reclaimOrphanLoops()
		out, err = exec.Command("losetup", "-f", "--show", img).CombinedOutput()
	}
	if err != nil {
		return fmt.Errorf("attach loop device: %s: %w", strings.TrimSpace(string(out)), err)
	}
	dev := strings.TrimSpace(string(out))
	if opts == "" {
		opts = "nosuid,nodev"
	}
	out, err = exec.Command("mount", "-t", "ext4", "-o", opts, dev, mnt).CombinedOutput()
	if err != nil {
		_ = exec.Command("losetup", "-d", dev).Run()
		return fmt.Errorf("mount guest disk image: %s: %w", strings.TrimSpace(string(out)), err)
	}
	return nil
}

const minGuestDiskMB int64 = 64

func (e *Engine) layerMount(id string) string {
	return filepath.Join(e.idir(id), "layer")
}

func (e *Engine) layerImage(id string) string {
	return filepath.Join(e.idir(id), "layer.img")
}

func (e *Engine) upperDir(id string) string {
	if isMounted(e.layerMount(id)) {
		return filepath.Join(e.layerMount(id), "upper")
	}
	return filepath.Join(e.idir(id), "upper")
}

func (e *Engine) workDir(id string) string {
	if isMounted(e.layerMount(id)) {
		return filepath.Join(e.layerMount(id), "work")
	}
	return filepath.Join(e.idir(id), "work")
}

func (e *Engine) meminfoPath(id string) string {
	return filepath.Join(e.idir(id), "proc-meminfo")
}

func (e *Engine) cpuinfoPath(id string) string {
	return filepath.Join(e.idir(id), "proc-cpuinfo")
}

func (e *Engine) statPath(id string) string {
	return filepath.Join(e.idir(id), "proc-stat")
}

func (e *Engine) cpuSysfsPath(id string) string {
	return filepath.Join(e.idir(id), "sys-cpu")
}

// ensureDiskQuota puts overlay upper/work on a loop+ext4 image sized to disk_mb
// so guest df / shows the limit and writes past it return ENOSPC.
// Existing guests keep their current upper until the next start, then migrate.
func (e *Engine) ensureDiskQuota(m *Meta) error {
	if m.Spec.DiskMB < minGuestDiskMB {
		return nil
	}
	img := e.layerImage(m.ID)
	mnt := e.layerMount(m.ID)
	if _, err := os.Stat(img); os.IsNotExist(err) {
		if err := os.MkdirAll(filepath.Dir(img), 0o750); err != nil {
			return err
		}
		f, err := os.OpenFile(img, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		if err != nil {
			return fmt.Errorf("create guest disk image: %w", err)
		}
		if err := f.Truncate(m.Spec.DiskMB << 20); err != nil {
			f.Close()
			_ = os.Remove(img)
			return fmt.Errorf("size guest disk image: %w", err)
		}
		if err := f.Close(); err != nil {
			_ = os.Remove(img)
			return err
		}
		out, err := exec.Command("mkfs.ext4", "-F", "-m", "0", img).CombinedOutput()
		if err != nil {
			_ = os.Remove(img)
			return fmt.Errorf("format guest disk image: %s: %w", strings.TrimSpace(string(out)), err)
		}
	} else if err != nil {
		return err
	}
	if err := os.MkdirAll(mnt, 0o750); err != nil {
		return err
	}
	if !isMounted(mnt) {
		if err := mountLoopExt4(img, mnt, "nosuid,nodev"); err != nil {
			return err
		}
	}
	for _, name := range []string{"upper", "work"} {
		if err := os.MkdirAll(filepath.Join(mnt, name), 0o755); err != nil {
			return err
		}
	}
	legacy := filepath.Join(e.idir(m.ID), "upper")
	dest := filepath.Join(mnt, "upper")
	if err := migrateLegacyUpper(legacy, dest); err != nil {
		return err
	}
	owner := e.guestOwner(m)
	if err := os.Chown(dest, owner, owner); err != nil {
		return fmt.Errorf("set quota upper ownership: %w", err)
	}
	return e.writeGuestMeminfo(m)
}

func migrateLegacyUpper(legacy, dest string) error {
	st, err := os.Stat(legacy)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if !st.IsDir() {
		return nil
	}
	entries, err := os.ReadDir(legacy)
	if err != nil || len(entries) == 0 {
		return err
	}
	destEntries, err := os.ReadDir(dest)
	if err != nil {
		return err
	}
	if len(destEntries) > 0 {
		return nil
	}
	out, err := exec.Command("cp", "-a", legacy+"/.", dest+"/").CombinedOutput()
	if err != nil {
		return fmt.Errorf("migrate upper layer onto quota disk: %s: %w", strings.TrimSpace(string(out)), err)
	}
	return os.Rename(legacy, legacy+".migrated")
}

func (e *Engine) writeGuestMeminfo(m *Meta) error {
	return e.writeGuestVisibility(m)
}

func (e *Engine) writeGuestCPUInfo(m *Meta) error {
	return e.writeGuestVisibility(m)
}

// guestCPUSet pins a VPS to ceil(vcpus) host CPUs so nproc/sched_getaffinity in the
// guest match its plan. The start CPU is derived from the id to spread VPSes across the host.
func (e *Engine) guestCPUSet(id string, vcpus float64) string {
	if e.CG == nil {
		return ""
	}
	host := e.CG.HostCPUs()
	n := int(math.Ceil(vcpus))
	if n < 1 {
		n = 1
	}
	if len(host) == 0 || n >= len(host) {
		return ""
	}
	h := fnv.New32a()
	h.Write([]byte(id))
	start := int(h.Sum32() % uint32(len(host)))
	picked := make([]string, 0, n)
	for i := 0; i < n; i++ {
		picked = append(picked, strconv.Itoa(host[(start+i)%len(host)]))
	}
	return strings.Join(picked, ",")
}

func (e *Engine) writeGuestVisibility(m *Meta) error {
	if m == nil {
		return nil
	}
	in := vresource.GuestVisInput{
		RAMMB:  m.Spec.RAMMB,
		SwapMB: proto.SwapLimitMB(m.Spec),
		VCPUs:  m.Spec.CPU,
	}
	if e.CG != nil {
		in.ActualBytes = e.CG.MemoryCurrent(m.ID)
	}
	// Prefer live cgroup v2 stats when the VRE helper is available.
	ms := vresource.CollectVPSMemStats(m.ID)
	if ms.Current > 0 {
		in.ActualBytes = ms.Current
		in.ActiveAnon = ms.ActiveAnon
		in.InactiveAnon = ms.InactiveAnon
		in.ActiveFile = ms.ActiveFile
		in.InactiveFile = ms.InactiveFile
		in.File = ms.File
		in.Anon = ms.Anon
		in.SwapCurrent = ms.SwapCurrent
	}
	cs := vresource.CollectVPSCPUStats(m.ID)
	in.UsageUsec = cs.UsageUsec
	in.UserUsec = cs.UserUsec
	in.SystemUsec = cs.SystemUsec
	return vresource.WriteGuestVisibility(vresource.GuestVisPaths{
		Meminfo: e.meminfoPath(m.ID),
		CPUInfo: e.cpuinfoPath(m.ID),
		Stat:    e.statPath(m.ID),
		CPUSys:  e.cpuSysfsPath(m.ID),
	}, in)
}

// RefreshGuestVisibility rewrites virtual ProcFS/SysFS views for running guests.
func (e *Engine) RefreshGuestVisibility() {
	if e == nil {
		return
	}
	e.mu.Lock()
	ids := make([]string, 0, len(e.meta))
	for id, m := range e.meta {
		if m == nil {
			continue
		}
		if m.State == proto.StateRunning || m.Desired == "running" {
			ids = append(ids, id)
		}
	}
	e.mu.Unlock()
	for _, id := range ids {
		if e.CG != nil && !e.CG.Alive(id) {
			continue
		}
		m, err := e.get(id)
		if err != nil || m == nil {
			continue
		}
		_ = e.writeGuestVisibility(m)
	}
}

func backingLoop(mnt string) string {
	b, _ := os.ReadFile("/proc/self/mounts")
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[1] == mnt && strings.HasPrefix(f[0], "/dev/loop") {
			return f[0]
		}
	}
	return ""
}

func (e *Engine) unmountLayer(id string) {
	mnt := e.layerMount(id)
	dev := backingLoop(mnt)
	if isMounted(mnt) {
		if err := exec.Command("umount", mnt).Run(); err != nil {
			_ = exec.Command("umount", "-l", mnt).Run()
		}
	}
	if dev != "" {
		_ = exec.Command("losetup", "-d", dev).Run()
	}
}
