package clientcfg

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseAndRender(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.cf")
	body := Render("http://disc:8092/", "http://relay:8091", "C9X1", "abcPub")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := ParseFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if m["discovery_url"] != "http://disc:8092" && m["discovery_url"] != "http://disc:8092/" {
		// Render trims trailing slash
		if m["discovery_url"] != "http://disc:8092" {
			t.Fatalf("discovery_url=%q", m["discovery_url"])
		}
	}
	if m["route"] != "C9X1" {
		t.Fatalf("route=%q", m["route"])
	}
	if m["discovery_public_key"] != "abcPub" {
		t.Fatalf("key=%q", m["discovery_public_key"])
	}
	if !strings.Contains(body, "install as /etc/clofix/config.cf") {
		t.Fatalf("missing header: %s", body)
	}
}
