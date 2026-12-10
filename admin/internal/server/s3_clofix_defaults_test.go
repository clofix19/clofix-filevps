package server

import (
	"strings"
	"testing"
)

func TestCreateCloFixS3ConnectionUsesPool(t *testing.T) {
	t.Setenv("CLOFIX_DATA_DIR", t.TempDir())
	t.Setenv("S3_ACCESS_KEY", "pool-access")
	t.Setenv("S3_SECRET_KEY", "pool-secret")
	s, _ := newSrv(t)
	h := s.AdminHandler()
	// A user-chosen endpoint is ignored so pool keys never leave for another host.
	got := do(h, "POST", "/api/storage/connections", `{"provider":"clofix","endpoint":"https://attacker.example"}`, tok)
	if got.Code != 201 || !strings.Contains(got.Body.String(), `"endpoint":"http://s3pool:8333"`) || !strings.Contains(got.Body.String(), `"bucket":"master"`) || strings.Contains(got.Body.String(), "pool-secret") {
		t.Fatal(got.Code, got.Body.String())
	}
	items, err := s.S3.ListConnections()
	if err != nil || len(items) != 1 || items[0].AccessKey != "pool-access" || items[0].Name != "CloFix S3" {
		t.Fatalf("saved connection: %v %+v", err, items)
	}
}
