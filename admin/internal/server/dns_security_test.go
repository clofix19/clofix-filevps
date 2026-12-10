package server

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestDNSBucketAndSlip(t *testing.T) {
	l := newDNSLimiter()
	now := time.Now()
	for i := 0; i < 5; i++ {
		if ok, _ := l.allowClient("c", now, 1, 5); !ok {
			t.Fatalf("burst query %d limited", i)
		}
	}
	ok, n := l.allowClient("c", now, 1, 5)
	if ok || n != 1 {
		t.Fatalf("6th query must be limited: ok=%v n=%d", ok, n)
	}
	if ok, _ := l.allowClient("c", now.Add(1100*time.Millisecond), 1, 5); !ok {
		t.Fatal("bucket must refill")
	}
	rt := &dnsRuntime{}
	req := new(dns.Msg)
	req.SetQuestion("x.example.", dns.TypeA)
	if m, send := rt.limitedReply(req, "udp", 1, "slip", 2); send || m != nil {
		t.Fatal("odd limited query is dropped with slip=2")
	}
	if m, send := rt.limitedReply(req, "udp", 2, "slip", 2); !send || !m.Truncated {
		t.Fatal("every 2nd limited query gets TC=1")
	}
	if m, send := rt.limitedReply(req, "udp", 2, "drop", 2); send || m != nil {
		t.Fatal("drop action never answers")
	}
	if m, _ := rt.limitedReply(req, "tcp", 1, "drop", 2); m.Rcode != dns.RcodeRefused {
		t.Fatal("TCP gets REFUSED")
	}
}

func TestDNSBanAfterRepeatedViolations(t *testing.T) {
	l := newDNSLimiter()
	now := time.Now()
	for i := 0; i < 4; i++ {
		if l.violation("198.51.100.1", now.Add(time.Duration(i)*time.Second), 5, time.Minute) {
			t.Fatalf("banned too early at %d", i)
		}
	}
	if l.violation("198.51.100.1", now.Add(3500*time.Millisecond), 5, time.Minute) {
		t.Fatal("violations within the same second count once")
	}
	if !l.violation("198.51.100.1", now.Add(5*time.Second), 5, time.Minute) || !l.banned("198.51.100.1", now.Add(6*time.Second)) {
		t.Fatal("5 violations in a minute must ban")
	}
	if l.banned("198.51.100.1", now.Add(2*time.Minute)) {
		t.Fatal("ban expires")
	}
	l.violation("198.51.100.2", now, 1, time.Minute)
	if !l.unban("198.51.100.2") || l.banned("198.51.100.2", now) {
		t.Fatal("unban")
	}
}

func TestDNSRRLKeyAndClientKey(t *testing.T) {
	ip := net.ParseIP("192.0.2.77")
	if k := dnsClientKey(ip, 24, 56); k != "192.0.2.0/24" {
		t.Fatal(k)
	}
	a := dnsRRLKey(ip, "abc123.victim.com.", dns.RcodeNameError, 24, 56)
	b := dnsRRLKey(ip, "zzz999.victim.com.", dns.RcodeNameError, 24, 56)
	if a != b {
		t.Fatalf("random-subdomain NXDOMAINs share one bucket: %s %s", a, b)
	}
	if dnsRRLKey(ip, "a.victim.com.", 0, 24, 56) == dnsRRLKey(ip, "b.victim.com.", 0, 24, 56) {
		t.Fatal("positive answers are keyed per name")
	}
}

func TestDNSRateLimitBansFloodingClient(t *testing.T) {
	s, _ := newSrv(t)
	sec := defaultDNSSecurity()
	sec.RateLimit.QPSPerIP, sec.RateLimit.Burst, sec.RateLimit.Action = 1, 2, "drop"
	sec.DDoS.BanAfter = 1
	s.dnsRT().apply(sec)
	ip := net.ParseIP("192.168.9.9")
	var dropped int
	for i := 0; i < 10; i++ {
		m := new(dns.Msg)
		m.SetQuestion("flood.clofix.internal.", dns.TypeA)
		if _, send := s.processDNS(m, ip, "udp"); !send {
			dropped++
		}
	}
	if dropped < 7 || !s.dnsRT().limiter.banned(ip.String(), time.Now()) {
		t.Fatalf("flood dropped=%d banned=%v", dropped, s.dnsRT().limiter.banned(ip.String(), time.Now()))
	}
}

func TestDNSFirewallRuleOrderAndMatch(t *testing.T) {
	mk := func(prio int, action, match string, extra func(*dnsFirewallRule)) dnsFirewallRule {
		r := dnsFirewallRule{ID: fmt.Sprintf("r%d", prio), Priority: prio, Action: action, Match: match, Enabled: true}
		if extra != nil {
			extra(&r)
		}
		return r
	}
	sec := defaultDNSSecurity()
	sec.Firewall.Rules = []dnsFirewallRule{
		mk(50, "block", "*.example.com", nil),
		mk(10, "allow", "good.example.com", nil),
		mk(20, "refuse", "regex:^ads[0-9]*\\.", nil),
		mk(30, "block", "*", func(r *dnsFirewallRule) { r.QTypes = []string{"TXT"}; r.ClientCIDRs = []string{"10.231.0.0/16"} }),
		mk(5, "drop", "off.example.com", func(r *dnsFirewallRule) { r.Enabled = false }),
	}
	rt := &dnsRuntime{limiter: newDNSLimiter(), blocklist: newDNSBlocklist(), cache: newDNSCache(10)}
	rt.apply(sec)
	cases := []struct {
		name   string
		qtype  uint16
		client string
		want   string
	}{
		{"good.example.com.", dns.TypeA, "127.0.0.1", "allow"},
		{"bad.example.com.", dns.TypeA, "127.0.0.1", "block"},
		{"example.com.", dns.TypeA, "127.0.0.1", "block"},
		{"ads12.tracker.net.", dns.TypeA, "127.0.0.1", "refuse"},
		{"anything.org.", dns.TypeTXT, "10.231.0.5", "block"},
		{"anything.org.", dns.TypeTXT, "127.0.0.1", ""},
		{"off.example.com.", dns.TypeA, "127.0.0.1", "block"},
	}
	for _, c := range cases {
		r, ok := rt.matchFirewall(c.name, c.qtype, net.ParseIP(c.client))
		got := ""
		if ok {
			got = r.Action
		}
		if got != c.want {
			t.Fatalf("%s %s from %s: got %q want %q", c.name, dns.TypeToString[c.qtype], c.client, got, c.want)
		}
	}
	for _, bad := range []dnsFirewallRule{{Action: "nuke", Match: "x.com"}, {Action: "block", Match: ""}, {Action: "block", Match: "regex:("}, {Action: "redirect", Match: "x.com"}, {Action: "block", Match: "x.com", QTypes: []string{"BOGUS"}}} {
		if _, err := compileDNSRule(bad); err == nil {
			t.Fatalf("rule %+v must be rejected", bad)
		}
	}
}

func TestDNSBlocklistParseAndAllowWins(t *testing.T) {
	feed := "# comment\n0.0.0.0 evil.example\n127.0.0.1 localhost\n0.0.0.0 0.0.0.0\nphish.test ! inline\nnot-a-domain\n*.wild.example\n1.2.3.4\n"
	got := parseDNSBlocklist(strings.NewReader(feed), 100)
	if strings.Join(got, ",") != "evil.example,phish.test,wild.example" {
		t.Fatalf("parsed %v", got)
	}
	b := newDNSBlocklist()
	b.setFeeds(map[string]string{"evil.example": "URLhaus"})
	b.setCustom([]string{"tracker.net"}, []string{"safe.evil.example"})
	if src, ok := b.match("cdn.evil.example."); !ok || src != "URLhaus" {
		t.Fatal("subdomains of a listed host are blocked")
	}
	if _, ok := b.match("safe.evil.example."); ok {
		t.Fatal("allow list wins over feeds")
	}
	if _, ok := b.match("x.safe.evil.example."); ok {
		t.Fatal("allow list covers subdomains")
	}
	if src, ok := b.match("a.tracker.net."); !ok || src != "custom block list" {
		t.Fatal("custom block list")
	}
	if _, ok := b.match("example."); ok {
		t.Fatal("parent of a listed host is not blocked")
	}
}

func TestDNSPipelineBlocksAndSinkholes(t *testing.T) {
	s, _ := newSrv(t)
	sec := defaultDNSSecurity()
	sec.Resolver.Enabled = false
	sec.Blocklist.Entries = []dnsBlockEntry{{ID: "e1", Domain: "malware.test", Action: "block", Enabled: true}, {ID: "e2", Domain: "paused.test", Action: "block"}}
	sec.Firewall.Rules = []dnsFirewallRule{{ID: "r1", Priority: 1, Action: "redirect", Match: "portal.test", RedirectTo: "192.0.2.10", Enabled: true}}
	s.dnsRT().apply(sec)
	ask := func(name string) *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion(name, dns.TypeA)
		out, _ := s.processDNS(m, net.ParseIP("127.0.0.1"), "udp")
		return out
	}
	if r := ask("x.malware.test."); r.Rcode != dns.RcodeNameError {
		t.Fatalf("blocked domain NXDOMAIN: %v", r)
	}
	if _, ok := s.dnsRT().blocklist.match("paused.test."); ok {
		t.Fatal("disabled entry must not block")
	}
	sec.Blocklist.Response = "sinkhole"
	s.dnsRT().apply(sec)
	if r := ask("x.malware.test."); len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "0.0.0.0" {
		t.Fatalf("sinkhole: %v", r)
	}
	if r := ask("portal.test."); len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "192.0.2.10" {
		t.Fatalf("redirect: %v", r)
	}
	if r := ask("outside.example."); r.Rcode != dns.RcodeRefused {
		t.Fatalf("resolver off refuses outside names: %v", r)
	}
	any := new(dns.Msg)
	any.SetQuestion("clofix.internal.", dns.TypeANY)
	if r, _ := s.processDNS(any, net.ParseIP("127.0.0.1"), "udp"); len(r.Answer) != 1 || r.Answer[0].Header().Rrtype != dns.TypeHINFO {
		t.Fatalf("ANY gets RFC 8482 HINFO: %v", r)
	}
	act := &s.dnsRT().stats
	if act.BlockedMalicious.Load() != 2 || act.BlockedFirewall.Load() != 1 {
		t.Fatalf("counters malicious=%d firewall=%d", act.BlockedMalicious.Load(), act.BlockedFirewall.Load())
	}
}

func TestDNSClientSubnetTrustedOnlyFromForwarders(t *testing.T) {
	s, _ := newSrv(t)
	sec := defaultDNSSecurity()
	sec.Resolver.Enabled = false
	sec.Firewall.Rules = []dnsFirewallRule{{ID: "g", Priority: 1, Action: "block", Match: "*", ClientCIDRs: []string{"10.231.0.9"}, Enabled: true}}
	s.dnsRT().apply(sec)
	ask := func(src string) int64 {
		before := s.dnsRT().stats.BlockedFirewall.Load()
		m := new(dns.Msg)
		m.SetQuestion("vps.clofix.internal.", dns.TypeA)
		o := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
		o.SetUDPSize(1232)
		o.Option = append(o.Option, &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 32, Address: net.ParseIP("10.231.0.9").To4()})
		m.Extra = append(m.Extra, o)
		s.processDNS(m, net.ParseIP(src), "udp")
		return s.dnsRT().stats.BlockedFirewall.Load() - before
	}
	if ask("172.18.0.5") != 1 {
		t.Fatal("ECS from a trusted worker identifies the guest")
	}
	if ask("203.0.113.5") != 0 {
		t.Fatal("ECS from an untrusted source must be ignored")
	}
}

func TestDNSSecurityValidation(t *testing.T) {
	sec := defaultDNSSecurity()
	if err := validateDNSSecurity(sec); err != nil {
		t.Fatal(err)
	}
	bad := sec
	bad.Resolver.AllowedClients = []string{"0.0.0.0/0"}
	if validateDNSSecurity(bad) == nil {
		t.Fatal("0.0.0.0/0 makes an open resolver")
	}
	bad = sec
	bad.Resolver.Upstreams = []string{"not an ip"}
	if validateDNSSecurity(bad) == nil {
		t.Fatal("bad upstream")
	}
	bad = sec
	bad.Blocklist.Feeds = []dnsFeed{{ID: "x", URL: "ftp://x"}}
	if validateDNSSecurity(bad) == nil {
		t.Fatal("feed URL must be http(s)")
	}
}

func TestDNSSecurityAPI(t *testing.T) {
	t.Setenv("CLOFIX_DATA_DIR", t.TempDir())
	s, _ := newSrv(t)
	h := s.AdminHandler()
	got := do(h, "GET", "/api/dns/security", "", tok)
	if got.Code != 200 || !strings.Contains(got.Body.String(), `"dnssec":"validate"`) {
		t.Fatal(got.Code, got.Body.String())
	}
	rule := do(h, "POST", "/api/dns/firewall/rules", `{"name":"no ads","action":"block","match":"*.ads.example","priority":10,"enabled":true}`, tok)
	if rule.Code != 200 || !strings.Contains(rule.Body.String(), "no ads") {
		t.Fatal(rule.Code, rule.Body.String())
	}
	if bad := do(h, "POST", "/api/dns/firewall/rules", `{"action":"block","match":"regex:("}`, tok); bad.Code != 400 {
		t.Fatal(bad.Code)
	}
	s.dns.Lock()
	id := s.dns.Security.Firewall.Rules[0].ID
	sec := s.dns.Security
	s.dns.Unlock()
	if upd := do(h, "PUT", "/api/dns/firewall/rules/"+id, `{"name":"no ads","action":"refuse","match":"*.ads.example","enabled":true}`, tok); upd.Code != 200 {
		t.Fatal(upd.Code, upd.Body.String())
	}
	sec.RateLimit.QPSPerIP = 77
	sec.Blocklist.Feeds = nil
	body := fmt.Sprintf(`{"resolver":{"enabled":true,"upstreams":["9.9.9.9"],"dnssec":"strict"},"rate_limit":{"enabled":true,"qps_per_ip":%d},"ddos":{"enabled":true},"blocklist":{"enabled":false,"feeds":[]}}`, sec.RateLimit.QPSPerIP)
	if put := do(h, "PUT", "/api/dns/security", body, tok); put.Code != 200 || !strings.Contains(put.Body.String(), `"qps_per_ip":77`) || !strings.Contains(put.Body.String(), `"action":"refuse"`) {
		t.Fatal(put.Code, put.Body.String())
	}
	if act := do(h, "GET", "/api/dns/activity", "", tok); act.Code != 200 || !strings.Contains(act.Body.String(), `"counters"`) {
		t.Fatal(act.Code, act.Body.String())
	}
	if del := do(h, "DELETE", "/api/dns/firewall/rules/"+id, "", tok); del.Code != 200 {
		t.Fatal(del.Code)
	}
	if missing := do(h, "DELETE", "/api/dns/bans/1.2.3.4", "", tok); missing.Code != 404 {
		t.Fatal(missing.Code)
	}
	if cfg := s.dnsRT().config(); cfg.Resolver.DNSSEC != "strict" || cfg.Resolver.Upstreams[0] != "9.9.9.9" {
		t.Fatalf("runtime not updated: %+v", cfg.Resolver)
	}
}
