package server

import (
	"strings"
	"testing"
	"time"

	"github.com/clofix/filevps/admin/internal/store"
	"github.com/clofix/filevps/worker/pkg/proto"
)

func TestCertificateDue(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	off := false
	on := acmeSettings{}
	cases := []struct {
		name string
		rec  certificateRecord
		set  acmeSettings
		want bool
	}{
		{"fresh LE cert", certificateRecord{Issuer: "acme", State: "issued", Expires: now.Add(80 * 24 * time.Hour)}, on, false},
		{"LE inside 30 days", certificateRecord{Issuer: "acme", State: "issued", Expires: now.Add(29 * 24 * time.Hour)}, on, true},
		{"custom renew window", certificateRecord{Issuer: "acme", State: "issued", Expires: now.Add(40 * 24 * time.Hour)}, acmeSettings{RenewDays: 45}, true},
		{"expired LE cert", certificateRecord{Issuer: "acme", State: "issued", Expires: now.Add(-time.Hour)}, on, true},
		{"internal outside 7 days", certificateRecord{Issuer: "internal", State: "issued", Expires: now.Add(20 * 24 * time.Hour)}, on, false},
		{"internal inside 7 days", certificateRecord{Issuer: "internal", State: "issued", Expires: now.Add(6 * 24 * time.Hour)}, on, true},
		{"failed retries", certificateRecord{Issuer: "acme", State: "failed"}, on, true},
		{"failed in backoff", certificateRecord{Issuer: "acme", State: "failed", NextAttempt: now.Add(time.Minute)}, on, false},
		{"fresh pending", certificateRecord{Issuer: "acme", State: "pending", Updated: now.Add(-time.Minute)}, on, false},
		{"stale pending", certificateRecord{Issuer: "acme", State: "pending", Updated: now.Add(-time.Hour)}, on, true},
		{"per-cert opt out", certificateRecord{Issuer: "acme", State: "issued", Expires: now, NoAutoRenew: true}, on, false},
		{"global auto renew off", certificateRecord{Issuer: "acme", State: "issued", Expires: now}, acmeSettings{AutoRenew: &off}, false},
	}
	for _, c := range cases {
		if got := certificateDue(c.rec, c.set, now); got != c.want {
			t.Errorf("%s: due=%v want %v", c.name, got, c.want)
		}
	}
	for attempts, want := range map[int]time.Duration{1: time.Hour, 2: 2 * time.Hour, 4: 8 * time.Hour, 6: 24 * time.Hour, 20: 24 * time.Hour} {
		if got := certRetryBackoff(attempts); got != want {
			t.Errorf("backoff(%d)=%v want %v", attempts, got, want)
		}
	}
}

func TestCertificateSettingsAndIssuer(t *testing.T) {
	t.Setenv("CLOFIX_ACME_EMAIL", "")
	s, m := newSrv(t)
	h := s.AdminHandler()
	m.SaveInstance(store.Instance{ID: "vps-le01ab", State: proto.StateRunning, Spec: proto.InstanceSpec{IPAddress: "10.231.0.11", SSHPort: 22000}})

	if w := do(h, "POST", "/api/certificates", `{"domain":"shop.example.com","target":"vps","resource_id":"vps-le01ab"}`, tok); w.Code != 409 {
		t.Fatalf("public name needs an email: %d", w.Code)
	}
	for body, code := range map[string]int{
		`{"email":"not-an-email","auto_renew":true}`:                                   400,
		`{"email":"ops@example.com","auto_renew":true,"renew_days":90}`:                400,
		`{"email":"ops@example.com","staging":true,"auto_renew":true,"renew_days":20}`: 200,
	} {
		if w := do(h, "PUT", "/api/certificates/settings", body, tok); w.Code != code {
			t.Fatalf("%s: want %d got %d %s", body, code, w.Code, w.Body.String())
		}
	}
	w := do(h, "GET", "/api/certificates", "", tok)
	if !strings.Contains(w.Body.String(), `"email":"ops@example.com"`) || !strings.Contains(w.Body.String(), `"renew_days":20`) || !strings.Contains(w.Body.String(), letsEncryptStagingURL) {
		t.Fatalf("settings view: %s", w.Body.String())
	}
	reloaded := loadCertificates(strings.TrimSuffix(s.certificates.path, "/certificates.json"))
	if reloaded.Settings.Email != "ops@example.com" || !reloaded.Settings.Staging || reloaded.Settings.renewDays() != 20 {
		t.Fatalf("settings persist: %+v", reloaded.Settings)
	}

	for body, code := range map[string]int{
		`{"domain":"shop.clofix.internal","target":"vps","resource_id":"vps-le01ab","issuer":"letsencrypt"}`: 400,
		`{"domain":"shop.example.com","target":"vps","resource_id":"vps-le01ab","issuer":"internal"}`:        400,
		`{"domain":"shop.example.com","target":"vps","resource_id":"vps-le01ab","issuer":"bogus"}`:           400,
	} {
		if w := do(h, "POST", "/api/certificates", body, tok); w.Code != code {
			t.Fatalf("%s: want %d got %d %s", body, code, w.Code, w.Body.String())
		}
	}

	k1, err := s.certificates.accountKey()
	if err != nil {
		t.Fatal(err)
	}
	k2, _ := s.certificates.accountKey()
	if !k1.Equal(k2) {
		t.Fatal("ACME account key is reused")
	}

	if w := do(h, "POST", "/api/certificates", `{"domain":"in.clofix.internal","target":"vps","resource_id":"vps-le01ab"}`, tok); w.Code != 201 {
		t.Fatalf("internal: %d %s", w.Code, w.Body.String())
	}
	if w := do(h, "PUT", "/api/certificates/in.clofix.internal/auto-renew", `{"auto_renew":false}`, tok); w.Code != 200 || !strings.Contains(w.Body.String(), `"no_auto_renew":true`) {
		t.Fatalf("per-cert auto-renew: %d %s", w.Code, w.Body.String())
	}
	if w := do(h, "POST", "/api/certificates/in.clofix.internal/renew", "", tok); w.Code != 200 || !strings.Contains(w.Body.String(), `"state":"issued"`) {
		t.Fatalf("renew internal: %d %s", w.Code, w.Body.String())
	}
	if w := do(h, "POST", "/api/certificates/missing.clofix.internal/renew", "", tok); w.Code != 404 {
		t.Fatalf("renew missing: %d", w.Code)
	}
}
