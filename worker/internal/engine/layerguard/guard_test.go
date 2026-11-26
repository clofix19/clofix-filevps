package layerguard

import (
	"path/filepath"
	"testing"
)

func TestAuthorizeRevokePreservesStaging(t *testing.T) {
	dir := t.TempDir()
	g := New(dir)
	if err := g.AuthorizeWriteLayer("vps-1", "sshs-1", 0); err != nil {
		t.Fatal(err)
	}
	ok, n, dirs := g.Status("vps-1")
	if !ok || n != 1 || len(dirs) != 1 {
		t.Fatalf("status %+v %d %v", ok, n, dirs)
	}
	staging := filepath.Join(dir, "instances", "vps-1", "ssh-sessions", "sshs-1", "staging")
	if dirs[0] != staging {
		t.Fatalf("staging path %s", dirs[0])
	}
	if err := g.Revoke("vps-1", "sshs-1", 0); err != nil {
		t.Fatal(err)
	}
	ok, n, _ = g.Status("vps-1")
	if ok || n != 0 {
		t.Fatal("expected locked after revoke")
	}
	if _, err := filepath.Glob(staging); err != nil {
		t.Fatal(err)
	}
}
