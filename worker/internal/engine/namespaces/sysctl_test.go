//go:build linux

package namespaces

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestApplyGuestSysctls(t *testing.T) {
	proc := t.TempDir()
	for _, s := range guestNetSysctls {
		p := filepath.Join(proc, "sys", s.key)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("0"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ipv4 := filepath.Join(proc, "sys/net/ipv4")
	_ = os.WriteFile(filepath.Join(ipv4, "tcp_available_congestion_control"), []byte("reno cubic bbr\n"), 0o644)
	_ = os.WriteFile(filepath.Join(ipv4, "tcp_congestion_control"), []byte("cubic"), 0o644)

	applyGuestSysctls(proc)

	for _, s := range guestNetSysctls {
		got, _ := os.ReadFile(filepath.Join(proc, "sys", s.key))
		if string(got) != s.value {
			t.Fatalf("%s = %q, want %q", s.key, got, s.value)
		}
	}
	if got, _ := os.ReadFile(filepath.Join(ipv4, "tcp_congestion_control")); string(got) != "bbr" {
		t.Fatalf("congestion control = %q, want bbr", got)
	}
}

func TestGuestSysctlShellCoversAll(t *testing.T) {
	sh := guestSysctlShell()
	for _, s := range guestNetSysctls {
		if !strings.Contains(sh, "/proc/sys/"+s.key) {
			t.Fatalf("shell snippet missing %s", s.key)
		}
	}
}
