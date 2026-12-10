package server

import (
	"encoding/json"
	"strings"
	"testing"

	dock "github.com/clofix/filevps/worker/pkg/docker"
)

func TestDockerHardeningToggle(t *testing.T) {
	s, _ := newSrv(t)
	h := s.AdminHandler()
	read := func() map[string]any {
		w := do(h, "GET", "/api/docker/security", "", tok)
		if w.Code != 200 {
			t.Fatal(w.Body.String())
		}
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	sec := read()
	defs := sec["defaults"].(map[string]any)
	for _, k := range []string{"no_privileged", "no_host_network", "no_docker_socket", "cap_drop_all", "no_new_privileges", "tenant_isolation"} {
		if defs[k] != true {
			t.Fatalf("%s enforced by default: %v", k, defs)
		}
	}
	for k, want := range map[string]bool{"no_host_mounts": true, "pids_limit": true, "log_limits": true, "no_swap": true, "read_only_root": false, "pinned_images": false} {
		if defs[k] != want {
			t.Fatalf("%s default %v: %v", k, want, defs)
		}
	}
	if w := do(h, "PUT", "/api/docker/security/hardening", `{"pinned_images":true,"pids_limit":false}`, tok); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if p := s.dockerPolicy(); !p.RequirePinnedImages || !p.NoPIDsLimit {
		t.Fatalf("opt-in and default-on toggles: %+v", p)
	}
	if w := do(h, "PUT", "/api/docker/security/hardening", `{"pinned_images":false,"pids_limit":true}`, tok); w.Code != 200 || s.dockerPolicy() != (dock.Hardening{}) {
		t.Fatalf("reset: %+v", s.dockerPolicy())
	}
	if sec["can_edit"] != true {
		t.Fatal("platform admin can edit")
	}

	if w := do(h, "PUT", "/api/docker/security/hardening", `{"tenant_isolation":false}`, tok); w.Code != 400 {
		t.Fatalf("tenant isolation locked: %d", w.Code)
	}
	if w := do(h, "PUT", "/api/docker/security/hardening", `{"no_privileged":false,"cap_drop_all":false}`, tok); w.Code != 200 {
		t.Fatalf("disable: %d %s", w.Code, w.Body.String())
	}
	defs = read()["defaults"].(map[string]any)
	if defs["no_privileged"] != false || defs["cap_drop_all"] != false || defs["no_host_network"] != true {
		t.Fatalf("partial update: %v", defs)
	}
	pol := s.dockerPolicy()
	if !pol.AllowPrivileged || !pol.KeepCapabilities || pol.AllowHostNetwork {
		t.Fatalf("policy %+v", pol)
	}
	spec := dock.ContainerSpec{ID: dockerRandID("dck"), Name: "p", Image: "nginx", RAMMB: 128, CPU: 0.5, Privileged: true}
	if err := spec.ValidateWith(pol); err != nil {
		t.Fatalf("privileged allowed when disabled: %v", err)
	}
	spec.HostNetwork = true
	if err := spec.ValidateWith(pol); err == nil {
		t.Fatal("host network still blocked")
	}
	if err := validateComposePolicy("services:\n  x:\n    privileged: true\n", pol); err != nil {
		t.Fatalf("compose privileged allowed: %v", err)
	}
	if err := validateComposePolicy("services:\n  x:\n    volumes: [/var/run/docker.sock:/var/run/docker.sock]\n", pol); err == nil {
		t.Fatal("docker.sock still blocked")
	}

	j, err := s.queueDockerJob("w1", "admin", "image-pull", dock.Operation{Action: "image-pull", Image: "nginx"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(j.OpRaw), `"allow_privileged":true`) || !strings.Contains(string(j.OpRaw), `"keep_capabilities":true`) {
		t.Fatalf("job carries policy: %s", j.OpRaw)
	}

	if w := do(h, "PUT", "/api/docker/security/hardening", `{"no_privileged":true,"cap_drop_all":true}`, tok); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if s.dockerPolicy() != (dock.Hardening{}) {
		t.Fatalf("re-enforced: %+v", s.dockerPolicy())
	}
	s.docker.mu.Lock()
	events := len(s.docker.SecurityEvents)
	s.docker.mu.Unlock()
	if events < 2 {
		t.Fatalf("hardening changes recorded as security events: %d", events)
	}
}
