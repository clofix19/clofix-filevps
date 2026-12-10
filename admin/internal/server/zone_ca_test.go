package server

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"strings"
	"testing"
	"time"
)

func TestZoneCAIssuesForServedNamesOnly(t *testing.T) {
	s, _ := newSrv(t)
	h := s.AdminHandler()
	s.dns.Lock()
	s.dns.Records["wp"] = dnsRecord{ID: "wp", Name: "wp.clofix.internal", Type: "A", Value: "10.231.0.2", Port: 27000, TTL: 60, Source: "manual", Resource: "manual"}
	s.dns.Unlock()

	cert, err := s.getNamedCertificate(&tls.ClientHelloInfo{ServerName: "wp.clofix.internal"})
	if err != nil {
		t.Fatal(err)
	}
	ca, err := s.zoneAuthority()
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	if _, err := cert.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "wp.clofix.internal"}); err != nil {
		t.Fatalf("leaf verifies against zone CA: %v", err)
	}
	if !ca.cert.PermittedDNSDomainsCritical || len(ca.cert.PermittedDNSDomains) != 1 || ca.cert.PermittedDNSDomains[0] != "clofix.internal" {
		t.Fatalf("CA is name-constrained to the zone: %v", ca.cert.PermittedDNSDomains)
	}
	again, _ := s.getNamedCertificate(&tls.ClientHelloInfo{ServerName: "WP.clofix.internal"})
	if again != cert {
		t.Fatal("leaf is cached per host")
	}
	for _, host := range []string{"", "nope.clofix.internal", "example.com", "wp.clofix.internal.evil.com"} {
		if _, err := s.getNamedCertificate(&tls.ClientHelloInfo{ServerName: host}); err == nil {
			t.Fatalf("%q must not get a certificate", host)
		}
	}

	// A certificate for an outside name signed by this CA must not verify.
	outside := &x509.Certificate{SerialNumber: zoneCASerial(), Subject: pkix.Name{CommonName: "example.com"}, DNSNames: []string{"example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(nil, outside, ca.cert, &ca.key.PublicKey, ca.key)
	if err == nil {
		bad, _ := x509.ParseCertificate(der)
		if _, err := bad.Verify(x509.VerifyOptions{Roots: roots, DNSName: "example.com"}); err == nil {
			t.Fatal("name constraint must reject names outside the zone")
		}
	}

	reloaded, err := loadOrCreateZoneCA(strings.TrimSuffix(s.dns.file, "/dns.json"), "clofix.internal")
	if err != nil || !reloaded.cert.Equal(ca.cert) {
		t.Fatalf("CA persists across restarts: %v", err)
	}
	w := do(h, "GET", "/api/dns/ca.crt", "", tok)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "BEGIN CERTIFICATE") {
		t.Fatalf("CA download: %d", w.Code)
	}
	if w := do(h, "GET", "/api/dns/ca.crt", "", ""); w.Code != 401 {
		t.Fatalf("CA download requires sign-in: %d", w.Code)
	}
}
