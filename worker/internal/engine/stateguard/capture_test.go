package stateguard

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInitAndCaptureDiff(t *testing.T) {
	state := t.TempDir()
	id := "vps-test1"
	upper := filepath.Join(state, "upper")
	_ = os.MkdirAll(filepath.Join(upper, "etc"), 0o755)
	_ = os.WriteFile(filepath.Join(upper, "etc", "hostname"), []byte("one\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(upper, "var", "log"), 0o755)
	_ = os.WriteFile(filepath.Join(upper, "var", "log", "syslog"), []byte("noise\n"), 0o644)

	path, err := InitRepo(state, id)
	if err != nil {
		t.Fatal(err)
	}
	if path == "" {
		t.Fatal("empty path")
	}

	r1, err := CaptureUpper(state, id, upper)
	if err != nil {
		t.Fatal(err)
	}
	if r1.FileCount != 1 {
		t.Fatalf("want 1 inventoried file (logs excluded), got %d changes=%v", r1.FileCount, r1.Changes)
	}
	// first capture: all added
	if len(r1.Changes) != 1 || r1.Changes[0].Status != "added" {
		t.Fatalf("first capture changes: %+v", r1.Changes)
	}

	_ = os.WriteFile(filepath.Join(upper, "etc", "hostname"), []byte("two\n"), 0o644)
	r2, err := CaptureUpper(state, id, upper)
	if err != nil {
		t.Fatal(err)
	}
	if len(r2.Changes) != 1 || r2.Changes[0].Status != "modified" {
		t.Fatalf("second capture want modified: %+v", r2.Changes)
	}
}

func TestExcluded(t *testing.T) {
	if !excluded("var/log/a") || !excluded("tmp/x") {
		t.Fatal("expected exclusions")
	}
	if excluded("etc/nginx/nginx.conf") {
		t.Fatal("etc should not be excluded")
	}
}

func TestModeFromEntryExecutableHeuristic(t *testing.T) {
	got := modeFromEntry(hashEntry{Path: "usr/sbin/nginx", Mode: "-rw-------"})
	if got&0o111 == 0 {
		t.Fatalf("want executable bits on usr/sbin/nginx, got %04o", got)
	}
	got = modeFromEntry(hashEntry{Path: "etc/init.d/nginx", Mode: "-rw-------"})
	if got&0o111 == 0 {
		t.Fatalf("want executable bits on etc/init.d/nginx, got %04o", got)
	}
	got = modeFromEntry(hashEntry{Path: "etc/nginx/nginx.conf", Mode: "-rw-r--r--"})
	if got&0o111 != 0 {
		t.Fatalf("conf must stay non-exec, got %04o", got)
	}
}

func TestActivateRestoreAfterDelete(t *testing.T) {
	state := t.TempDir()
	id := "vps-restore1"
	upper := filepath.Join(state, "upper")
	_ = os.MkdirAll(filepath.Join(upper, "usr", "sbin"), 0o755)
	_ = os.WriteFile(filepath.Join(upper, "usr", "sbin", "nginx"), []byte("nginx-bin-v1"), 0o755)
	_ = os.MkdirAll(filepath.Join(upper, "etc", "nginx"), 0o755)
	_ = os.WriteFile(filepath.Join(upper, "etc", "nginx", "nginx.conf"), []byte("worker_processes 1;\n"), 0o644)

	if _, err := CaptureUpper(state, id, upper); err != nil {
		t.Fatal(err)
	}
	if err := ActivateCommit(state, id, "sgc-with-nginx", "", upper, upper); err != nil {
		t.Fatal(err)
	}
	_ = os.RemoveAll(filepath.Join(upper, "usr"))
	_ = os.RemoveAll(filepath.Join(upper, "etc", "nginx"))
	if _, err := os.Stat(filepath.Join(upper, "usr", "sbin", "nginx")); err == nil {
		t.Fatal("nginx should be gone before heal")
	}
	if _, err := HealQuarantine(state, id, upper, upper); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(upper, "usr", "sbin", "nginx"))
	if err != nil {
		t.Fatalf("restore failed: %v", err)
	}
	if string(b) != "nginx-bin-v1" {
		t.Fatalf("restored content %q", b)
	}

	// Capture a without-nginx inventory, then ensure activate removes the binary.
	_ = os.Remove(filepath.Join(upper, "usr", "sbin", "nginx"))
	if _, err := CaptureUpper(state, id, upper); err != nil {
		t.Fatal(err)
	}
	if err := FreezeCommitInventory(state, id, "sgc-without-nginx"); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(upper, "usr", "sbin", "nginx"), []byte("nginx-bin-v2"), 0o755)
	if err := ActivateCommit(state, id, "sgc-without-nginx", "sgc-without-nginx", upper, upper); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(upper, "usr", "sbin", "nginx")); err == nil {
		t.Fatal("nginx should be removed after activate without-nginx")
	}
}
