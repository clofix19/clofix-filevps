package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	dock "github.com/clofix/filevps/worker/pkg/docker"
)

func TestDockerScanResultsAPI(t *testing.T) {
	s, _ := newSrv(t)
	h := s.AdminHandler()
	result := `{"status":"completed","image":"nginx:1.27-alpine","scanner":"trivy 0.62.1","counts":{"CRITICAL":1,"HIGH":2,"MEDIUM":0,"LOW":0,"UNKNOWN":0},"total":3,"fixable":2,"vulnerabilities":[{"id":"CVE-1","severity":"CRITICAL","package":"curl","installed":"8.1","fixed":"8.2"}]}`
	op := dock.Operation{Action: "security-scan", Image: "nginx:1.27-alpine"}
	raw, _ := json.Marshal(op)
	now := time.Now().UTC()
	s.docker.mu.Lock()
	s.docker.Jobs["dcj-old"] = dockerJob{ID: "dcj-old", Owner: "admin", WorkerID: "w1", Action: "security-scan", State: "FAILED", Error: "trivy scan failed: boom", Logs: "boom", Created: now.Add(-time.Hour), OpRaw: raw}
	s.docker.Jobs["dcj-new"] = dockerJob{ID: "dcj-new", Owner: "admin", WorkerID: "w1", Action: "security-scan", State: "SUCCEEDED", Created: now, Finished: now, OpRaw: raw, ResultData: json.RawMessage(result)}
	s.docker.Jobs["dcj-other"] = dockerJob{ID: "dcj-other", Owner: "admin", Action: "container-start", State: "SUCCEEDED", Created: now}
	s.docker.mu.Unlock()

	w := do(h, "GET", "/api/docker/security", "", tok)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	var sec struct {
		Scanner string           `json:"scanner"`
		Scans   []map[string]any `json:"scans"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &sec); err != nil || len(sec.Scans) != 2 {
		t.Fatalf("scans: %v %s", err, w.Body.String())
	}
	if sec.Scans[0]["id"] != "dcj-new" || sec.Scans[0]["image"] != "nginx:1.27-alpine" || !strings.Contains(sec.Scanner, "trivy 0.62.1") {
		t.Fatalf("newest first with image and scanner: %s", w.Body.String())
	}
	if res, _ := sec.Scans[0]["result"].(map[string]any); res == nil || res["total"].(float64) != 3 || res["vulnerabilities"] != nil {
		t.Fatalf("list carries counts without findings: %v", sec.Scans[0])
	}

	d := do(h, "GET", "/api/docker/security/scans/dcj-new", "", tok)
	if d.Code != 200 || !strings.Contains(d.Body.String(), `"CVE-1"`) {
		t.Fatalf("detail: %d %s", d.Code, d.Body.String())
	}
	if f := do(h, "GET", "/api/docker/security/scans/dcj-old", "", tok); f.Code != 200 || !strings.Contains(f.Body.String(), `"logs":"boom"`) {
		t.Fatalf("failed scan detail has logs: %s", f.Body.String())
	}
	if nf := do(h, "GET", "/api/docker/security/scans/dcj-other", "", tok); nf.Code != 404 {
		t.Fatalf("non-scan job hidden: %d", nf.Code)
	}
	if del := do(h, "DELETE", "/api/docker/security/scans/dcj-other", "", tok); del.Code != 404 {
		t.Fatalf("non-scan job not deletable: %d", del.Code)
	}
	s.docker.mu.Lock()
	s.docker.Jobs["dcj-run"] = dockerJob{ID: "dcj-run", Owner: "admin", Action: "security-scan", State: "RUNNING", Created: now, OpRaw: raw}
	s.docker.mu.Unlock()
	if del := do(h, "DELETE", "/api/docker/security/scans/dcj-run", "", tok); del.Code != 409 {
		t.Fatalf("running scan kept: %d", del.Code)
	}
	if del := do(h, "DELETE", "/api/docker/security/scans/dcj-new", "", tok); del.Code != 204 {
		t.Fatalf("delete scan: %d %s", del.Code, del.Body.String())
	}
	if g := do(h, "GET", "/api/docker/security/scans/dcj-new", "", tok); g.Code != 404 {
		t.Fatalf("deleted scan gone: %d", g.Code)
	}
	if bad := do(h, "POST", "/api/docker/security/scan", `{"image":"--help"}`, tok); bad.Code != 400 {
		t.Fatalf("bad image rejected: %d %s", bad.Code, bad.Body.String())
	}
}
