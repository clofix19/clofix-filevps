package server

import (
	"crypto"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type testZoneKey struct {
	key  *dns.DNSKEY
	priv crypto.Signer
}

func newTestZoneKey(t *testing.T, zone string) testZoneKey {
	t.Helper()
	k := &dns.DNSKEY{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 300}, Flags: 257, Protocol: 3, Algorithm: dns.ECDSAP256SHA256}
	priv, err := k.Generate(256)
	if err != nil {
		t.Fatal(err)
	}
	return testZoneKey{key: k, priv: priv.(crypto.Signer)}
}

func (z testZoneKey) sign(t *testing.T, rrset []dns.RR) *dns.RRSIG {
	t.Helper()
	h := rrset[0].Header()
	sig := &dns.RRSIG{Hdr: dns.RR_Header{Name: h.Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 300}, TypeCovered: h.Rrtype, Algorithm: z.key.Algorithm, Labels: uint8(dns.CountLabel(h.Name)), OrigTtl: h.Ttl, Expiration: uint32(time.Now().Add(time.Hour).Unix()), Inception: uint32(time.Now().Add(-time.Hour).Unix()), KeyTag: z.key.KeyTag(), SignerName: z.key.Hdr.Name}
	if err := sig.Sign(z.priv, rrset); err != nil {
		t.Fatal(err)
	}
	return sig
}

// testDNSSECWorld is a tiny signed hierarchy: "." → "test." (signed), "plain." (unsigned).
type testDNSSECWorld struct {
	anchors []*dns.DS
	answers map[string][]dns.RR
	soa     map[string]dns.RR
}

func newTestDNSSECWorld(t *testing.T) *testDNSSECWorld {
	root, child := newTestZoneKey(t, "."), newTestZoneKey(t, "test.")
	w := &testDNSSECWorld{answers: map[string][]dns.RR{}, soa: map[string]dns.RR{}}
	add := func(z testZoneKey, rrs ...dns.RR) {
		k := strings.ToLower(rrs[0].Header().Name) + "|" + dns.TypeToString[rrs[0].Header().Rrtype]
		set := append([]dns.RR{}, rrs...)
		if z.key != nil {
			set = append(set, z.sign(t, rrs))
		}
		w.answers[k] = set
	}
	w.anchors = []*dns.DS{root.key.ToDS(dns.SHA256)}
	add(root, root.key)
	add(root, child.key.ToDS(dns.SHA256))
	add(child, child.key)
	a := func(name, ip string) dns.RR {
		rr, _ := dns.NewRR(name + " 300 IN A " + ip)
		return rr
	}
	add(child, a("www.test.", "192.0.2.1"))
	bad := a("bad.test.", "192.0.2.66")
	sig := child.sign(t, []dns.RR{a("bad.test.", "192.0.2.2")})
	w.answers["bad.test.|A"] = []dns.RR{bad, sig}
	w.answers["nosig.test.|A"] = []dns.RR{a("nosig.test.", "192.0.2.3")}
	w.answers["www.plain.|A"] = []dns.RR{a("www.plain.", "198.51.100.7")}
	for _, z := range []string{"test.", "plain."} {
		rr, _ := dns.NewRR(z + " 300 IN SOA ns." + z + " host." + z + " 1 3600 600 86400 60")
		w.soa[z] = rr
		w.answers[z+"|SOA"] = []dns.RR{rr}
	}
	return w
}

func (w *testDNSSECWorld) msg(name string, qtype uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.Response = true
	if rrs, ok := w.answers[strings.ToLower(dns.Fqdn(name))+"|"+dns.TypeToString[qtype]]; ok {
		m.Answer = append(m.Answer, rrs...)
		return m
	}
	for z, soa := range w.soa {
		if dns.IsSubDomain(z, dns.Fqdn(name)) {
			m.Ns = []dns.RR{soa}
		}
	}
	return m
}

func (w *testDNSSECWorld) query(name string, qtype uint16) (*dns.Msg, error) {
	return w.msg(name, qtype), nil
}

func TestDNSSECValidatorSecureBogusInsecure(t *testing.T) {
	w := newTestDNSSECWorld(t)
	v := newDNSSECValidator(w.anchors, w.query)
	check := func(name string, want int) {
		t.Helper()
		got, why := v.validate(w.msg(name, dns.TypeA), dns.Question{Name: name, Qtype: dns.TypeA, Qclass: dns.ClassINET}, false)
		if got != want {
			t.Fatalf("%s: status=%d want %d (%s)", name, got, want, why)
		}
	}
	check("www.test.", dnssecSecure)
	check("bad.test.", dnssecBogus)
	check("nosig.test.", dnssecBogus)
	check("www.plain.", dnssecInsecure)
}

func TestDNSSECValidatorWrongAnchorIsBogus(t *testing.T) {
	w := newTestDNSSECWorld(t)
	other := newTestDNSSECWorld(t)
	v := newDNSSECValidator(other.anchors, w.query)
	if got, _ := v.validate(w.msg("www.test.", dns.TypeA), dns.Question{Name: "www.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, false); got != dnssecBogus {
		t.Fatalf("root signed by an untrusted key must be bogus, got %d", got)
	}
}

func TestDNSSECStrictNegativeNeedsSignedDenial(t *testing.T) {
	w := newTestDNSSECWorld(t)
	v := newDNSSECValidator(w.anchors, w.query)
	q := dns.Question{Name: "missing.test.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	m := w.msg("missing.test.", dns.TypeA)
	if got, _ := v.validate(m, q, false); got != dnssecInsecure {
		t.Fatalf("validate mode passes negative answers without AD, got %d", got)
	}
	if got, _ := v.validate(m, q, true); got != dnssecBogus {
		t.Fatalf("strict mode needs signed denial records, got %d", got)
	}
}

func startTestUpstream(t *testing.T, w *testDNSSECWorld) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(rw dns.ResponseWriter, req *dns.Msg) {
		q := req.Question[0]
		m := w.msg(q.Name, q.Qtype)
		m.Id = req.Id
		m.RecursionAvailable = true
		_ = rw.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func TestForwardDNSValidatesThroughUpstream(t *testing.T) {
	s, _ := newSrv(t)
	w := newTestDNSSECWorld(t)
	up := startTestUpstream(t, w)
	sec := defaultDNSSecurity()
	sec.Resolver.Upstreams = []string{up}
	sec.Blocklist.Enabled = false
	rt := s.dnsRT()
	rt.apply(sec)
	rt.validator = newDNSSECValidator(w.anchors, rt.validatorQuery)
	ask := func(name string) *dns.Msg {
		t.Helper()
		m := new(dns.Msg)
		m.SetQuestion(name, dns.TypeA)
		m.RecursionDesired = true
		out, send := s.processDNS(m, net.ParseIP("127.0.0.1"), "udp")
		if !send || out == nil {
			t.Fatalf("%s: no answer", name)
		}
		return out
	}
	if r := ask("www.test."); r.Rcode != dns.RcodeSuccess || !r.AuthenticatedData || len(r.Answer) != 1 {
		t.Fatalf("secure answer: %v", r)
	}
	if r := ask("bad.test."); r.Rcode != dns.RcodeServerFailure {
		t.Fatalf("bogus answer must SERVFAIL: %v", r)
	}
	if r := ask("www.plain."); r.Rcode != dns.RcodeSuccess || r.AuthenticatedData {
		t.Fatalf("insecure answer passes without AD: %v", r)
	}
	if r := ask("www.test."); !r.AuthenticatedData || rt.stats.Cached.Load() == 0 {
		t.Fatalf("second lookup should come from cache with AD: %v cached=%d", r, rt.stats.Cached.Load())
	}
	if rt.stats.DNSSECBogus.Load() != 1 {
		t.Fatalf("bogus counter=%d", rt.stats.DNSSECBogus.Load())
	}
	m := new(dns.Msg)
	m.SetQuestion("www.test.", dns.TypeA)
	if out, _ := s.processDNS(m, net.ParseIP("203.0.113.9"), "udp"); out.Rcode != dns.RcodeRefused {
		t.Fatalf("public client must not get recursion (open resolver): %v", out)
	}
}
