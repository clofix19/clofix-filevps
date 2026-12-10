package lifecycle

import (
	"strings"
	"testing"
)

func TestDefaultGuestInitReapable(t *testing.T) {
	cur := defaultGuestInit()
	if guestInitNeedsUpgrade(cur) {
		t.Fatal("current default init must not need an upgrade")
	}
	old := []string{"/bin/sh", "-c", strings.Replace(strings.Replace(cur[2], "( ( ", "( ", 1), "& ); ", "& ", 1)}
	if !guestInitNeedsUpgrade(old) {
		t.Fatal("single-fork boot init must be upgraded")
	}
}

func TestServiceCatalogActivateScriptWordPress(t *testing.T) {
	script := serviceCatalogActivateScript("wordpress")
	if script == "" {
		t.Fatal("expected wordpress activate script")
	}
	for _, need := range []string{"/run/lock", "mariadb", "apache2", "wordpress-clofix", "a2enmod", "config-default.php", "clofix-urls.php", "clofix-mpm-tune", "MaxRequestWorkers", "innodb_buffer_pool_size", "opcache.memory_consumption"} {
		if !strings.Contains(script, need) {
			t.Fatalf("wordpress activate missing %q", need)
		}
	}
}

func TestServiceCatalogActivateScriptCLITools(t *testing.T) {
	script := serviceCatalogActivateScript("jq")
	if script == "" {
		t.Fatal("expected runtime prep even for CLI tools")
	}
	if !strings.Contains(script, "/run/lock") {
		t.Fatal("expected /run/lock prep")
	}
	if strings.Contains(script, "service apache2") {
		t.Fatal("jq should not start apache")
	}
}

func TestServiceCatalogStartUnits(t *testing.T) {
	got := serviceCatalogStartUnits("wordpress")
	if len(got) != 2 || got[0] != "mariadb" || got[1] != "apache2" {
		t.Fatalf("unexpected wordpress units: %#v", got)
	}
}
