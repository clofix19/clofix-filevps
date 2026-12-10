package lifecycle

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestUserDataScriptRunsOnce(t *testing.T) {
	dir := t.TempDir()
	counter := filepath.Join(dir, "count")
	script := userDataScript("#!/bin/sh\necho 'it''s here' >> " + counter + "\n")
	script = strings.NewReplacer("/var/lib/clofix", filepath.Join(dir, "state"), "/var/log/clofix-user-data.log", filepath.Join(dir, "log")).Replace(script)
	for i := 0; i < 2; i++ {
		if out, err := exec.Command("/bin/sh", "-c", script).CombinedOutput(); err != nil {
			t.Fatalf("run %d: %v %s", i, err, out)
		}
	}
	raw, err := os.ReadFile(counter)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(raw), "its here") != 1 {
		t.Fatalf("user data must run exactly once, got %q", raw)
	}
	done, _ := os.ReadFile(filepath.Join(dir, "state", "user-data.done"))
	if !strings.HasPrefix(string(done), "exit 0 ") {
		t.Fatalf("done marker: %q", done)
	}
}
