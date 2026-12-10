//go:build linux

package namespaces

import (
	"os"
	"path/filepath"
	"strings"
)

type sysctl struct{ key, value string }

// guestNetSysctls are per-network-namespace knobs, so each VPS gets its own
// copy and host-wide settings (vm.*, net.core.netdev_*) are never touched.
// Ephemeral ports start at 10240 so they cannot steal common service ports.
var guestNetSysctls = []sysctl{
	{"net/core/somaxconn", "65535"},
	{"net/ipv4/tcp_max_syn_backlog", "65535"},
	{"net/ipv4/ip_local_port_range", "10240 65535"},
	{"net/ipv4/tcp_tw_reuse", "1"},
	{"net/ipv4/tcp_fin_timeout", "15"},
	{"net/ipv4/tcp_max_tw_buckets", "262144"},
	{"net/ipv4/tcp_keepalive_time", "300"},
	{"net/ipv4/tcp_keepalive_intvl", "30"},
	{"net/ipv4/tcp_keepalive_probes", "5"},
	{"net/ipv4/tcp_fastopen", "3"},
	{"net/ipv4/tcp_slow_start_after_idle", "0"},
	{"net/ipv4/tcp_mtu_probing", "1"},
	{"net/ipv4/tcp_notsent_lowat", "16384"},
	{"net/ipv4/tcp_syncookies", "1"},
	{"net/ipv4/tcp_rmem", "4096 131072 16777216"},
	{"net/ipv4/tcp_wmem", "4096 65536 16777216"},
}

// applyGuestSysctls writes the tuning into the namespace's /proc/sys (best
// effort: older kernels lack some per-netns knobs). BBR is used when the host
// kernel has it loaded; guests cannot load modules themselves.
func applyGuestSysctls(procDir string) {
	for _, s := range guestNetSysctls {
		_ = os.WriteFile(filepath.Join(procDir, "sys", s.key), []byte(s.value), 0o644)
	}
	cc := filepath.Join(procDir, "sys/net/ipv4/tcp_congestion_control")
	if avail, err := os.ReadFile(filepath.Join(procDir, "sys/net/ipv4/tcp_available_congestion_control")); err == nil {
		for _, name := range strings.Fields(string(avail)) {
			if name == "bbr" {
				_ = os.WriteFile(cc, []byte("bbr"), 0o644)
				break
			}
		}
	}
}

// guestSysctlShell is the same tuning as a shell snippet, for the user-namespace
// path where the guest network namespace is only created by `unshare --net`.
func guestSysctlShell() string {
	var b strings.Builder
	for _, s := range guestNetSysctls {
		b.WriteString("echo '" + s.value + "' > /proc/sys/" + s.key + " 2>/dev/null\n")
	}
	b.WriteString("grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null && echo bbr > /proc/sys/net/ipv4/tcp_congestion_control 2>/dev/null\n")
	return b.String()
}
