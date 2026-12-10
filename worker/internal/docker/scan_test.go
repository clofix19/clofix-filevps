package docker

import (
	"context"
	"strings"
	"testing"
)

func TestSummarizeTrivy(t *testing.T) {
	raw := []byte(`{"Metadata":{"OS":{"Family":"alpine","Name":"3.20.3"}},"Results":[
	 {"Target":"nginx (alpine 3.20.3)","Vulnerabilities":[
	  {"VulnerabilityID":"CVE-1","PkgName":"libssl3","InstalledVersion":"3.3.2","FixedVersion":"3.3.3","Severity":"HIGH","Title":"t1","PrimaryURL":"https://avd.aquasec.com/nvd/cve-1"},
	  {"VulnerabilityID":"CVE-2","PkgName":"busybox","InstalledVersion":"1.36","Severity":"LOW"},
	  {"VulnerabilityID":"CVE-3","PkgName":"curl","InstalledVersion":"8.1","FixedVersion":"8.2","Severity":"CRITICAL"},
	  {"VulnerabilityID":"CVE-3","PkgName":"curl","InstalledVersion":"8.1","FixedVersion":"8.2","Severity":"CRITICAL"},
	  {"VulnerabilityID":"CVE-4","PkgName":"zlib","InstalledVersion":"1","Severity":"weird"}]},
	 {"Target":"app/package-lock.json","Vulnerabilities":null}]}`)
	sum, err := summarizeTrivy("nginx:1.27-alpine", raw)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Status != "completed" || sum.OS != "alpine 3.20.3" || sum.Total != 4 || sum.Fixable != 2 {
		t.Fatalf("summary %+v", sum)
	}
	if sum.Counts["CRITICAL"] != 1 || sum.Counts["HIGH"] != 1 || sum.Counts["LOW"] != 1 || sum.Counts["UNKNOWN"] != 1 {
		t.Fatalf("counts %+v", sum.Counts)
	}
	if sum.Vulnerabilities[0].ID != "CVE-3" || sum.Vulnerabilities[1].ID != "CVE-1" || sum.Vulnerabilities[3].Severity != "UNKNOWN" {
		t.Fatalf("order %+v", sum.Vulnerabilities)
	}
	if _, err := summarizeTrivy("x", []byte("not json")); err == nil {
		t.Fatal("bad report rejected")
	}
}

func TestSecurityScanRejectsBadImage(t *testing.T) {
	m := New(t.TempDir())
	for _, img := range []string{"", "--help", "nginx latest", "a;b"} {
		if _, _, err := m.securityScan(context.Background(), img); err == nil || !strings.Contains(err.Error(), "image reference") {
			t.Fatalf("%q: %v", img, err)
		}
	}
}
