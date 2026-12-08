package server

import (
	"testing"
	"time"

	"github.com/clofix/connectx/policy"
	"github.com/clofix/filevps/worker/pkg/proto"
)

func TestConnectXScheduleAllowed(t *testing.T) {
	// Wednesday 12:00 UTC
	wedNoon := time.Date(2026, 5, 6, 12, 0, 0, 0, time.UTC)
	spec := proto.InstanceSpec{ConnectXZT: &proto.ConnectXZeroTrust{
		Access: proto.ConnectXZTAccess{Schedule: "Mon-Fri 09:00-18:00"},
	}}
	if !connectXScheduleAllowed(spec, wedNoon) {
		t.Fatal("expected Wed noon inside Mon-Fri 09-18")
	}
	sat := time.Date(2026, 5, 9, 12, 0, 0, 0, time.UTC)
	if connectXScheduleAllowed(spec, sat) {
		t.Fatal("expected Saturday denied")
	}
	early := time.Date(2026, 5, 6, 8, 0, 0, 0, time.UTC)
	if connectXScheduleAllowed(spec, early) {
		t.Fatal("expected 08:00 denied")
	}
	empty := proto.InstanceSpec{}
	if !connectXScheduleAllowed(empty, sat) {
		t.Fatal("empty schedule always allows")
	}
}

func TestEffectiveCommandDeny(t *testing.T) {
	zt := proto.DefaultConnectXZeroTrust()
	zt.Commands.Profile = policy.ProfileCustom
	zt.Commands.BuiltinsEnabled = true
	zt.Commands.PrivilegeEscalation = false
	zt.Commands.PackageInstall = false
	zt.Commands.DenyExtra = []string{"nc"}
	zt.Files.DownloadAllow = false
	spec := proto.InstanceSpec{ConnectXZT: &zt}
	profile, extra := effectiveCommandDeny(spec)
	if profile != policy.ProfileCustom {
		t.Fatalf("profile=%s", profile)
	}
	if len(extra) != 1 || extra[0] != "nc" {
		t.Fatalf("only Custom Command Rules should apply, got %v", extra)
	}
	eng := policy.New(policy.ProfileCustom, extra)
	if eng.Denied("apt update") || eng.Denied("sudo apt install x") || eng.Denied("curl http://x") {
		t.Fatal("categories/files/builtins must not inject hardcoded denials")
	}
	if !eng.Denied("nc -l") {
		t.Fatal("custom rule nc should deny")
	}

	zt.Commands.DenyExtra = nil
	spec.ConnectXZT = &zt
	profile, extra = effectiveCommandDeny(spec)
	if profile != policy.ProfileOff || len(extra) != 0 {
		t.Fatalf("empty custom list should disable filter, got %s %v", profile, extra)
	}

	zt.Commands.ShellAccess = false
	spec.ConnectXZT = &zt
	profile, extra = effectiveCommandDeny(spec)
	if profile != policy.ProfileCustom || len(extra) != 1 || extra[0] != ".*" {
		t.Fatalf("shell deny: profile=%s extra=%v", profile, extra)
	}
}

func TestConnectXHardExpiryMinutes(t *testing.T) {
	zt := proto.DefaultConnectXZeroTrust()
	zt.Session.AutoExpiry = true
	zt.Session.MaxDurationMinutes = 60
	zt.Session.ReauthMinutes = 30
	spec := proto.InstanceSpec{ConnectXZT: &zt}
	if got := connectXHardExpiryMinutes(spec); got != 30 {
		t.Fatalf("reauth should win, got %d", got)
	}
	zt.Session.ReauthMinutes = 0
	spec.ConnectXZT = &zt
	if got := connectXHardExpiryMinutes(spec); got != 60 {
		t.Fatalf("max duration, got %d", got)
	}
}

func TestConnectXMaxSessionsConcurrent(t *testing.T) {
	zt := proto.DefaultConnectXZeroTrust()
	zt.Session.MaxSessions = 5
	zt.Network.ConcurrentLimit = 2
	spec := proto.InstanceSpec{ConnectXZT: &zt}
	if got := connectXMaxSessions(spec); got != 2 {
		t.Fatalf("expected min concurrent, got %d", got)
	}
}

func TestConnectXGeoAllowed(t *testing.T) {
	zt := proto.DefaultConnectXZeroTrust()
	zt.Access.GeoMode = "allow"
	zt.Access.GeoCountries = []string{"US", "BD"}
	spec := proto.InstanceSpec{ConnectXZT: &zt}
	if !connectXGeoAllowed(spec, "US") {
		t.Fatal("US should allow")
	}
	if connectXGeoAllowed(spec, "DE") {
		t.Fatal("DE should deny")
	}
	if connectXGeoAllowed(spec, "") {
		t.Fatal("unknown country fail-closed on allow-list")
	}
	zt.Access.GeoMode = "block"
	spec.ConnectXZT = &zt
	if !connectXGeoAllowed(spec, "DE") {
		t.Fatal("DE should pass block-list")
	}
	if connectXGeoAllowed(spec, "US") {
		t.Fatal("US should be blocked")
	}
}

func TestConnectXFileAllowedMaxSize(t *testing.T) {
	zt := proto.DefaultConnectXZeroTrust()
	zt.Files.MaxFileMB = 1
	zt.Files.UploadAllow = true
	zt.Files.DownloadAllow = true
	spec := proto.InstanceSpec{ConnectXZT: &zt}
	if err := connectXFileAllowed(spec, cxFileWrite, "a.txt", 2<<20); err == nil {
		t.Fatal("expected oversize write denied")
	}
	if err := connectXFileAllowed(spec, cxFileWrite, "a.txt", 100); err != nil {
		t.Fatal(err)
	}
	// Without saved ZT bag, ACLs are skipped but size still applies via defaults.
	bare := proto.InstanceSpec{}
	if err := connectXFileAllowed(bare, cxFileWrite, "a.txt", int(connectXMaxFileBytes(bare)+1)); err == nil {
		t.Fatal("expected default max size enforcement")
	}
}

func TestFileTogglesDoNotInjectShellDeny(t *testing.T) {
	zt := proto.DefaultConnectXZeroTrust()
	zt.Commands.Profile = policy.ProfileCustom
	zt.Commands.DenyExtra = []string{"passwd"}
	zt.Files.UploadAllow = false
	zt.Files.DownloadAllow = false
	zt.Files.RestrictedPaths = []string{"/etc/shadow"}
	spec := proto.InstanceSpec{ConnectXZT: &zt}
	_, extra := effectiveCommandDeny(spec)
	if len(extra) != 1 || extra[0] != "passwd" {
		t.Fatalf("file toggles must not inject shell denials, got %v", extra)
	}
}
