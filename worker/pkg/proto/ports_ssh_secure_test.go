package proto

import "testing"

func TestManagedPublishedSkipsSSHWhenSecureEnabled(t *testing.T) {
	spec := InstanceSpec{SSHPort: 22000}
	if !SSHSecureEnabled(spec) {
		t.Fatal("nil SSHSecureAccess should default to enabled")
	}
	if ManagedPublished(spec, 22) {
		t.Fatal("secure SSH must not DNAT guest 22")
	}
	if !ManagedPublished(spec, 80) {
		t.Fatal("HTTP should still publish")
	}
	off := false
	spec.SSHSecureAccess = &off
	if SSHSecureEnabled(spec) {
		t.Fatal("explicit false should disable secure SSH")
	}
	if !ManagedPublished(spec, 22) {
		t.Fatal("legacy DNAT should publish SSH when secure access is off")
	}
}
