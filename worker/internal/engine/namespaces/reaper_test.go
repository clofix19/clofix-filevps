//go:build linux

package namespaces

import (
	"reflect"
	"testing"
)

func TestWrapWithReaper(t *testing.T) {
	shell := []string{"/bin/sh", "-c", "exec /bin/sleep infinity"}
	if got := wrapWithReaper(shell, guestReaperPath); !reflect.DeepEqual(got, append([]string{guestReaperPath, "-g", "--"}, shell...)) {
		t.Fatalf("shell init not wrapped: %v", got)
	}
	for _, argv := range [][]string{{"/sbin/init"}, {"/lib/systemd/systemd"}, {"/usr/bin/tini", "--", "x"}} {
		if got := wrapWithReaper(argv, guestReaperPath); !reflect.DeepEqual(got, argv) {
			t.Fatalf("init system %v must not be wrapped: %v", argv, got)
		}
	}
	if got := wrapWithReaper(shell, ""); !reflect.DeepEqual(got, shell) {
		t.Fatalf("no reaper available must leave argv: %v", got)
	}
}
