package server

import "testing"

func TestVREIsPlatformAdminResource(t *testing.T) {
	if !platformAdminResource("vre") {
		t.Fatal("vre must be platform-admin only")
	}
	if permissionResource("/api/vre/overview") != "vre" {
		t.Fatalf("got %q", permissionResource("/api/vre/overview"))
	}
	if permissionResource("/api/vre/optimization/run") != "vre" {
		t.Fatalf("got %q", permissionResource("/api/vre/optimization/run"))
	}
}
