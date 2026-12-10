package server

import (
	"crypto/tls"
	"strings"
	"testing"

	"github.com/clofix/filevps/admin/internal/store"
	"github.com/clofix/filevps/worker/pkg/proto"
)

func TestCertificateTargetsRouteAndIssueInternal(t *testing.T) {
	t.Setenv("CLOFIX_ACME_EMAIL", "")
	s, m := newSrv(t)
	h := s.AdminHandler()
	m.SaveInstance(store.Instance{ID: "vps-cert01ab", State: proto.StateRunning, Spec: proto.InstanceSpec{IPAddress: "10.231.0.9", Hostname: "web9", SSHPort: 22000}})
	s.dns.Lock()
	s.dns.Records["other"] = dnsRecord{ID: "other", Name: "taken.clofix.internal", Type: "A", Value: "10.231.0.3", Port: 27000, TTL: 60, Source: "manual", Resource: "manual"}
	s.dns.Unlock()

	w := do(h, "POST", "/api/certificates", `{"domain":"shop.clofix.internal","target":"vps","resource_id":"vps-cert01ab"}`, tok)
	if w.Code != 201 || !strings.Contains(w.Body.String(), `"state":"issued"`) || !strings.Contains(w.Body.String(), `"issuer":"internal"`) {
		t.Fatalf("internal VPS certificate: %d %s", w.Code, w.Body.String())
	}
	if p, ok := s.namedHTTPPort("shop.clofix.internal"); !ok || p != proto.HostHTTPPort(22000) {
		t.Fatalf("certificate binding routes to the VPS HTTP port: %d %v", p, ok)
	}
	if _, err := s.getNamedCertificate(&tls.ClientHelloInfo{ServerName: "shop.clofix.internal"}); err != nil {
		t.Fatalf("TLS serves the bound name: %v", err)
	}

	w = do(h, "POST", "/api/certificates", `{"domain":"shop2.clofix.internal","target":"vps","resource_id":"vps-cert01ab","port":443}`, tok)
	if w.Code != 201 {
		t.Fatalf("port 443: %d %s", w.Code, w.Body.String())
	}
	if p, _ := s.namedHTTPPort("shop2.clofix.internal"); p != proto.HostHTTPSPort(22000) {
		t.Fatalf("port 443 maps to the VPS HTTPS port: %d", p)
	}

	for body, code := range map[string]int{
		`{"domain":"taken.clofix.internal","target":"vps","resource_id":"vps-cert01ab"}`:          409,
		`{"domain":"shop.example.com","target":"vps","resource_id":"vps-cert01ab"}`:               409,
		`{"domain":"x.clofix.internal","target":"worker","resource_id":"vps-cert01ab"}`:           400,
		`{"domain":"x.clofix.internal","target":"vps","resource_id":"vps-missing"}`:               404,
		`{"domain":"x.clofix.internal","target":"vps","resource_id":"vps-cert01ab","port":70000}`: 400,
	} {
		if w := do(h, "POST", "/api/certificates", body, tok); w.Code != code {
			t.Fatalf("%s: want %d, got %d %s", body, code, w.Code, w.Body.String())
		}
	}

	if w := do(h, "DELETE", "/api/certificates/shop.clofix.internal", "", tok); w.Code != 200 {
		t.Fatalf("delete: %d", w.Code)
	}
	if _, ok := s.namedHTTPPort("shop.clofix.internal"); ok {
		t.Fatal("deleted certificate no longer routes")
	}
}
