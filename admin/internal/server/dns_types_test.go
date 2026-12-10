package server

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestDNSExtraRecordTypes(t *testing.T) {
	cases := []struct {
		typ, value, want string
		qtype            uint16
	}{
		{"MX", "10 mail.example.com", "10 mail.example.com.", dns.TypeMX},
		{"SRV", "10 5 443 app.example.com.", "10 5 443 app.example.com.", dns.TypeSRV},
		{"CAA", `0 issue "letsencrypt.org"`, `0 issue "letsencrypt.org"`, dns.TypeCAA},
		{"NS", "ns1.example.com", "ns1.example.com.", dns.TypeNS},
		{"PTR", "host.example.com", "host.example.com.", dns.TypePTR},
	}
	s, _ := newSrv(t)
	for _, c := range cases {
		name := strings.ToLower(c.typ) + ".clofix.internal"
		rec, err := newManualDNSRecord(name, c.typ, c.value, 0, 60, "", "manual", "", 60)
		if err != nil || rec.Value != c.want {
			t.Fatalf("%s: value=%q err=%v", c.typ, rec.Value, err)
		}
		s.dns.Lock()
		s.dns.Records[rec.ID] = rec
		s.dns.Unlock()
		out, err := s.answerDNS(encodeDNSQuery(name, c.qtype))
		if err != nil {
			t.Fatal(err)
		}
		m := new(dns.Msg)
		if err := m.Unpack(out); err != nil || len(m.Answer) != 1 || m.Answer[0].Header().Rrtype != c.qtype {
			t.Fatalf("%s answer: %v %v", c.typ, err, m)
		}
	}
	for _, bad := range []struct{ typ, value string }{
		{"MX", "mail.example.com"},
		{"SRV", "10 5 0 app.example.com"},
		{"CAA", `0 bogus "x"`},
		{"NS", "10.0.0.1 extra"},
		{"MX", "10 mail.example.com; evil"},
	} {
		if _, err := newManualDNSRecord("x.clofix.internal", bad.typ, bad.value, 0, 60, "", "manual", "", 60); err == nil {
			t.Fatalf("%s %q accepted", bad.typ, bad.value)
		}
	}
	if _, err := newManualDNSRecord("x.clofix.internal", "MX", "10 mail.example.com", 25, 60, "", "manual", "", 60); err == nil {
		t.Fatal("port on MX rejected")
	}
	if _, err := newManualDNSRecord("x.clofix.internal", "MX", "10 mail.example.com", 0, 60, "", "vps", "vps-1", 60); err == nil {
		t.Fatal("MX requires manual target")
	}
	mx1 := dnsRecord{ID: "m1", Name: "mx.clofix.internal", Type: "MX", Value: "10 a.example.com."}
	mx2 := dnsRecord{ID: "m2", Name: "mx.clofix.internal", Type: "MX", Value: "20 b.example.com."}
	if err := applyDNSFailoverInput(&mx2, dnsRecordInput{}, []dnsRecord{mx1}); err != nil {
		t.Fatalf("second MX allowed: %v", err)
	}
	dup := mx1
	dup.ID = "m3"
	if err := applyDNSFailoverInput(&dup, dnsRecordInput{}, []dnsRecord{mx1}); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("identical MX rejected: %v", err)
	}
}
