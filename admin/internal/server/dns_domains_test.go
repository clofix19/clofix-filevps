package server

import (
	"context"
	"strings"
	"testing"
)

func TestDNSCustomDomains(t *testing.T) {
	s, _ := newSrv(t)
	h := s.AdminHandler()

	if w := do(h, "POST", "/api/dns/domains", `{"name":"example.com"}`, tok); w.Code != 201 || !strings.Contains(w.Body.String(), `"verified":true`) {
		t.Fatalf("admin domain is active at once: %d %s", w.Code, w.Body.String())
	}
	for body, code := range map[string]int{
		`{"name":"shop.example.com"}`:  409,
		`{"name":"com"}`:               400,
		`{"name":"x.clofix.internal"}`: 409,
		`{"name":"1.2.3.4"}`:           400,
		`{"name":"example.com"}`:       409,
	} {
		if w := do(h, "POST", "/api/dns/domains", body, tok); w.Code != code {
			t.Fatalf("%s: want %d got %d %s", body, code, w.Code, w.Body.String())
		}
	}

	w := do(h, "POST", "/api/dns/records", `{"zone":"example.com","name":"www","type":"A","value":"10.231.0.5","ttl":60}`, tok)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"name":"www.example.com"`) {
		t.Fatalf("record under the domain: %d %s", w.Code, w.Body.String())
	}
	if !s.dnsIsLocal("www.example.com.") || !s.dnsIsLocal("nope.example.com.") {
		t.Fatal("verified domain is authoritative")
	}
	if got := s.lookupDNS("www.example.com.", "A"); len(got) != 1 || got[0].Value != "10.231.0.5" {
		t.Fatalf("lookup: %+v", got)
	}
	if w := do(h, "POST", "/api/dns/records", `{"name":"evil.google.com","type":"A","value":"1.2.3.4","ttl":60}`, tok); !strings.Contains(w.Body.String(), `"name":"evil.google.com.clofix.internal"`) {
		t.Fatalf("names outside every zone stay inside the CloFix zone: %d %s", w.Code, w.Body.String())
	}
	if w := do(h, "POST", "/api/dns/records", `{"name":"api.example.com","type":"A","value":"10.231.0.6","ttl":60}`, tok); !strings.Contains(w.Body.String(), `"name":"api.example.com"`) {
		t.Fatalf("a full name under an added domain lands in that domain: %d %s", w.Code, w.Body.String())
	}
	if w := do(h, "POST", "/api/dns/records", `{"zone":"missing.org","name":"a","type":"A","value":"1.2.3.4","ttl":60}`, tok); w.Code != 404 {
		t.Fatalf("unknown zone: %d", w.Code)
	}

	// Mirroring exposes every CloFix-zone name under the domain.
	s.dns.Lock()
	s.dns.Records["wp"] = dnsRecord{ID: "wp", Name: "wp.clofix.internal", Type: "CNAME", Value: "vps-1.vps.clofix.internal.", Port: 27000, TTL: 60, Source: "manual", Resource: "manual"}
	s.dns.Records["vps1"] = dnsRecord{ID: "vps1", Name: "vps-1.vps.clofix.internal", Type: "A", Value: "10.231.0.2", TTL: 60, Source: "manual", Resource: "manual"}
	s.dns.Unlock()
	if w := do(h, "POST", "/api/dns/domains", `{"name":"example.org","mirror":true}`, tok); w.Code != 201 {
		t.Fatalf("mirror domain: %d %s", w.Code, w.Body.String())
	}
	got := s.lookupDNS("wp.example.org.", "A")
	if len(got) != 2 || got[0].Name != "wp.example.org" || got[0].Value != "vps-1.vps.example.org." || got[1].Name != "vps-1.vps.example.org" {
		t.Fatalf("mirrored lookup: %+v", got)
	}
	if p, ok := s.namedHTTPPort("wp.example.org"); !ok || p != 27000 {
		t.Fatalf("mirrored HTTP route: %d %v", p, ok)
	}
	if w := do(h, "PUT", "/api/dns/domains/example.org", `{"mirror":false}`, tok); w.Code != 200 {
		t.Fatalf("mirror off: %d", w.Code)
	}
	if got := s.lookupDNS("wp.example.org.", "A"); len(got) != 0 {
		t.Fatalf("mirror off stops answers: %+v", got)
	}

	// Unverified domains are never served.
	s.dns.Lock()
	s.dns.Domains["pending.net"] = dnsDomain{Name: "pending.net", Owner: "acct-x", Token: "tok123"}
	s.dns.Records["p"] = dnsRecord{ID: "p", Name: "www.pending.net", Type: "A", Value: "10.231.0.9", TTL: 60, Source: "manual", Resource: "manual"}
	s.dns.Unlock()
	if s.dnsIsLocal("www.pending.net.") || len(s.lookupDNS("www.pending.net.", "A")) != 0 {
		t.Fatal("unverified domain must not answer")
	}
	oldTXT, oldNS := dnsVerifyLookupTXT, dnsVerifyLookupNS
	t.Cleanup(func() { dnsVerifyLookupTXT, dnsVerifyLookupNS = oldTXT, oldNS })
	dnsVerifyLookupNS = func(_ context.Context, name string) ([]string, error) {
		if name == "moved.io" {
			return []string{"ns2.clofix.internal"}, nil
		}
		return []string{"ns1.registrar.example"}, nil
	}
	dnsVerifyLookupTXT = func(_ context.Context, name string) ([]string, error) { return []string{"other"}, nil }
	if w := do(h, "POST", "/api/dns/domains/pending.net/verify", "", tok); !strings.Contains(w.Body.String(), `"verified":false`) || !strings.Contains(w.Body.String(), "ns1.registrar.example") {
		t.Fatalf("wrong TXT and foreign nameservers keep it pending: %s", w.Body.String())
	}
	if w := do(h, "GET", "/api/dns", "", tok); !strings.Contains(w.Body.String(), `"nameservers":["ns1.clofix.internal","ns2.clofix.internal"]`) {
		t.Fatalf("default nameservers are listed")
	}
	s.dns.Lock()
	s.dns.Domains["moved.io"] = dnsDomain{Name: "moved.io", Owner: "acct-y", Token: "t2"}
	s.dns.Unlock()
	if w := do(h, "POST", "/api/dns/domains/moved.io/verify", "", tok); !strings.Contains(w.Body.String(), `"verified":true`) || !strings.Contains(w.Body.String(), `"delegated":true`) {
		t.Fatalf("pointing the nameservers here verifies the domain: %s", w.Body.String())
	}
	if w := do(h, "PUT", "/api/dns/zone", `{"ttl":60,"nameservers":["ns1.clofix.com","ns2.clofix.com"],"auto_vps":true}`, tok); w.Code != 200 || !strings.Contains(w.Body.String(), `"domain":"clofix.internal"`) || !strings.Contains(w.Body.String(), `"ns1.clofix.com"`) {
		t.Fatalf("zone save keeps the zone name and stores nameservers: %d %s", w.Code, w.Body.String())
	}
	dnsVerifyLookupTXT = func(_ context.Context, name string) ([]string, error) {
		if name != "_clofix-challenge.pending.net" {
			t.Fatalf("TXT name %q", name)
		}
		return []string{"clofix-verify=tok123"}, nil
	}
	if w := do(h, "POST", "/api/dns/domains/pending.net/verify", "", tok); !strings.Contains(w.Body.String(), `"verified":true`) {
		t.Fatalf("matching TXT verifies: %s", w.Body.String())
	}
	if !s.dnsIsLocal("www.pending.net.") {
		t.Fatal("verified domain answers")
	}

	w = do(h, "DELETE", "/api/dns/domains/example.com", "", tok)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"records":2`) {
		t.Fatalf("delete removes its records: %d %s", w.Code, w.Body.String())
	}
	if s.dnsIsLocal("www.example.com.") {
		t.Fatal("deleted domain no longer answers")
	}
	if w := do(h, "GET", "/api/dns", "", tok); !strings.Contains(w.Body.String(), `"domains":[`) || !strings.Contains(w.Body.String(), "_clofix-challenge.pending.net") {
		t.Fatalf("view lists domains: %s", w.Body.String()[:200])
	}
}
