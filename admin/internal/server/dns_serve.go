package server

import (
	"fmt"
	"log"
	"net"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/clofix/filevps/worker/pkg/proto"
	"github.com/miekg/dns"
)

var dnsGuestSubnet = mustCIDR("10.231.0.0/16")

// ServeDNS serves the controller zone and, when the resolver is enabled, forwards
// other names upstream. Both run through the DNS security pipeline in processDNS.
// Bind failures are logged; the admin API stays up.
func (s *Server) ServeDNS(addr string) {
	if addr == "" {
		addr = envOr("CLOFIX_DNS_LISTEN", ":53")
	}
	rt := s.dnsRT()
	go rt.janitor()
	handler := dns.HandlerFunc(s.serveDNSMsg)
	if ln, err := net.Listen("tcp", addr); err != nil {
		log.Printf("DNS tcp listen %s: %v", addr, err)
	} else {
		srv := &dns.Server{Listener: &dnsLimitListener{Listener: ln, rt: rt}, Net: "tcp", Handler: handler, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, MaxTCPQueries: 128, IdleTimeout: rt.tcpIdle}
		go func() { _ = srv.ActivateAndServe() }()
	}
	udp, err := net.ListenPacket("udp", addr)
	if err != nil {
		log.Printf("DNS listen %s: %v", addr, err)
		return
	}
	log.Printf("DNS zone %s on %s", s.dnsZoneDomain(), addr)
	srv := &dns.Server{PacketConn: udp, Net: "udp", Handler: handler, UDPSize: 4096}
	_ = srv.ActivateAndServe()
}

func (s *Server) serveDNSMsg(w dns.ResponseWriter, req *dns.Msg) {
	rt := s.dnsRT()
	transport := "tcp"
	if _, ok := w.RemoteAddr().(*net.UDPAddr); ok {
		transport = "udp"
	}
	if transport == "udp" {
		cfg := rt.config()
		n := rt.inflight.Add(1)
		defer rt.inflight.Add(-1)
		if cfg.DDoS.Enabled && n > int64(cfg.DDoS.UDPWorkers) {
			rt.stats.DroppedDDoS.Add(1)
			return
		}
	}
	resp, send := s.processDNS(req, addrIP(w.RemoteAddr()), transport)
	if !send || resp == nil {
		if transport == "tcp" {
			_ = w.Close()
		}
		return
	}
	_ = w.WriteMsg(resp)
}

// answerDNS runs one wire-format query through the pipeline as a loopback UDP client.
func (s *Server) answerDNS(in []byte) ([]byte, error) {
	req := new(dns.Msg)
	if err := req.Unpack(in); err != nil {
		return nil, err
	}
	resp, send := s.processDNS(req, net.IPv4(127, 0, 0, 1), "udp")
	if !send || resp == nil {
		return nil, nil
	}
	return resp.Pack()
}

func (s *Server) processDNS(req *dns.Msg, src net.IP, transport string) (*dns.Msg, bool) {
	rt := s.dnsRT()
	cfg := rt.config()
	now := time.Now()
	rt.stats.Queries.Add(1)
	client := src
	if ecs := dnsClientSubnet(req); ecs != nil && rt.trustedForwarder(src) && dnsGuestSubnet.Contains(ecs) {
		client = ecs
	}
	clientIP := ""
	if client != nil {
		clientIP = client.String()
	}
	resp := new(dns.Msg)
	if req.Response || len(req.Question) != 1 {
		resp.SetRcodeFormatError(req)
		return resp, true
	}
	resp.SetReply(req)
	if req.Opcode != dns.OpcodeQuery {
		resp.Rcode = dns.RcodeNotImplemented
		return resp, true
	}
	q := req.Question[0]
	qname := strings.ToLower(q.Name)
	qtype := dns.TypeToString[q.Qtype]
	if cfg.DDoS.Enabled {
		if rt.limiter.banned(clientIP, now) {
			rt.stats.DroppedDDoS.Add(1)
			return nil, false
		}
		if !rt.limiter.allowGlobal(now, float64(cfg.DDoS.GlobalQPS)) {
			rt.stats.DroppedDDoS.Add(1)
			return nil, false
		}
	}
	if cfg.RateLimit.Enabled && client != nil {
		key := dnsClientKey(client, cfg.RateLimit.IPv4Prefix, cfg.RateLimit.IPv6Prefix)
		ok, limited := rt.limiter.allowClient(key, now, float64(cfg.RateLimit.QPSPerIP), float64(cfg.RateLimit.Burst))
		if !ok {
			rt.stats.RateLimited.Add(1)
			if limited == 1 || limited%200 == 0 {
				rt.event(clientIP, qname, qtype, "rate limited")
			}
			if cfg.DDoS.Enabled && rt.limiter.violation(clientIP, now, cfg.DDoS.BanAfter, time.Duration(cfg.DDoS.BanMinutes)*time.Minute) {
				rt.event(clientIP, qname, qtype, fmt.Sprintf("banned for %d min (rate limit)", cfg.DDoS.BanMinutes))
			}
			return rt.limitedReply(req, transport, limited, cfg.RateLimit.Action, cfg.RateLimit.Slip)
		}
	}
	allowedClient := rt.clientAllowed(client)
	resp.RecursionAvailable = cfg.Resolver.Enabled && allowedClient
	if q.Qtype == dns.TypeANY && cfg.DDoS.Enabled && cfg.DDoS.RefuseAny {
		resp.Answer = []dns.RR{&dns.HINFO{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeHINFO, Class: dns.ClassINET, Ttl: 3600}, Cpu: "RFC8482"}}
		return s.finishDNS(req, resp, transport, cfg), true
	}
	skipBlocklist := false
	if rule, ok := rt.matchFirewall(qname, q.Qtype, client); ok {
		rt.hitRule(rule.ID)
		switch rule.Action {
		case "allow":
			skipBlocklist = true
		case "block":
			rt.stats.BlockedFirewall.Add(1)
			rt.event(clientIP, qname, qtype, "firewall: "+rule.label())
			resp.Rcode = dns.RcodeNameError
			return s.finishDNS(req, resp, transport, cfg), true
		case "refuse":
			rt.stats.BlockedFirewall.Add(1)
			rt.event(clientIP, qname, qtype, "firewall refused: "+rule.label())
			resp.Rcode = dns.RcodeRefused
			return s.finishDNS(req, resp, transport, cfg), true
		case "drop":
			rt.stats.BlockedFirewall.Add(1)
			rt.event(clientIP, qname, qtype, "firewall dropped: "+rule.label())
			return nil, false
		case "redirect":
			rt.stats.BlockedFirewall.Add(1)
			rt.event(clientIP, qname, qtype, "firewall redirect: "+rule.label()+" → "+rule.RedirectTo)
			s.redirectAnswer(req, resp, rule.RedirectTo, client, cfg, allowedClient)
			return s.finishDNS(req, resp, transport, cfg), true
		}
	}
	if !skipBlocklist && cfg.Blocklist.Enabled {
		if source, hit := rt.blocklist.match(qname); hit {
			rt.stats.BlockedMalicious.Add(1)
			rt.event(clientIP, qname, qtype, "malicious domain ("+source+")")
			dnsBlockedAnswer(resp, q, cfg.Blocklist.Response)
			return s.finishDNS(req, resp, transport, cfg), true
		}
	}
	switch {
	case s.dnsIsLocal(qname):
		s.authoritativeAnswer(req, resp, client)
	case cfg.Resolver.Enabled && allowedClient:
		resp = s.forwardDNS(req, cfg)
	default:
		resp.Rcode = dns.RcodeRefused
	}
	if transport == "udp" && cfg.DDoS.Enabled && cfg.DDoS.RRLPerAnswer > 0 && client != nil {
		key := dnsRRLKey(client, qname, resp.Rcode, cfg.RateLimit.IPv4Prefix, cfg.RateLimit.IPv6Prefix)
		if ok, limited := rt.limiter.allowRRL(key, now, float64(cfg.DDoS.RRLPerAnswer)); !ok {
			rt.stats.RateLimited.Add(1)
			if limited == 1 || limited%200 == 0 {
				rt.event(clientIP, qname, qtype, "response rate limited ("+dns.RcodeToString[resp.Rcode]+")")
			}
			return rt.limitedReply(req, transport, limited, "slip", cfg.RateLimit.Slip)
		}
	}
	return s.finishDNS(req, resp, transport, cfg), true
}

// finishDNS mirrors the client's EDNS and enforces the UDP response size.
func (s *Server) finishDNS(req, resp *dns.Msg, transport string, cfg dnsSecurity) *dns.Msg {
	resp.Id = req.Id
	resp.Response = true
	resp.Extra = dnsWithoutOPT(resp.Extra)
	size := dns.MinMsgSize
	if cfg.DDoS.Enabled && cfg.DDoS.MaxUDPNoEDNS > 0 {
		size = cfg.DDoS.MaxUDPNoEDNS
	}
	if opt := req.IsEdns0(); opt != nil {
		resp.SetEdns0(1232, opt.Do())
		size = int(opt.UDPSize())
		if size < dns.MinMsgSize {
			size = dns.MinMsgSize
		}
		if size > 1232 {
			size = 1232
		}
	}
	if transport == "udp" {
		resp.Truncate(size)
	}
	return resp
}

func (s *Server) dnsIsLocal(qname string) bool {
	name := canonicalCloFixName(qname)
	if _, ok := s.dnsServedZone(name); ok {
		return true
	}
	if s.dnsUnverifiedName(name) {
		return false
	}
	s.refreshDNSThrottled()
	s.dns.Lock()
	defer s.dns.Unlock()
	for _, rec := range s.dns.Records {
		if rec.Name == name {
			return true
		}
	}
	return false
}

func (s *Server) authoritativeAnswer(req, resp *dns.Msg, client net.IP) {
	q := req.Question[0]
	resp.Authoritative = true
	name := canonicalCloFixName(q.Name)
	zone, ok := s.dnsServedZone(name)
	if !ok {
		zone = s.dnsZoneDomain()
	}
	soa := s.dnsSOA(zone)
	switch q.Qtype {
	case dns.TypeSOA:
		if name == zone {
			resp.Answer = []dns.RR{soa}
			return
		}
	case dns.TypeNS:
		if name == zone && zone == s.dnsZoneDomain() {
			resp.Answer = []dns.RR{&dns.NS{Hdr: dns.RR_Header{Name: dns.Fqdn(zone), Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 3600}, Ns: "ns." + dns.Fqdn(zone)}}
			return
		}
		if name == zone {
			for _, ns := range s.dnsNameservers() {
				resp.Answer = append(resp.Answer, &dns.NS{Hdr: dns.RR_Header{Name: dns.Fqdn(zone), Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 3600}, Ns: dns.Fqdn(ns)})
			}
			return
		}
	}
	typ := dns.TypeToString[q.Qtype]
	guest := client != nil && dnsGuestSubnet.Contains(client)
	for _, rec := range s.lookupDNS(q.Name, typ) {
		if rec.Type == "A" && strings.HasPrefix(rec.Value, "10.231.") && !guest {
			rec.Value = "127.0.0.1"
		}
		if rec.Name == name {
			rec.Name = q.Name
		}
		if rr := dnsRecordRR(rec); rr != nil {
			resp.Answer = append(resp.Answer, rr)
		}
	}
	if len(resp.Answer) > 0 {
		return
	}
	resp.Ns = []dns.RR{soa}
	if mirrored, _, _ := s.dnsMirrorName(name); mirrored != "" && s.dnsNameExists(mirrored) {
		return
	}
	if name != zone && !s.dnsNameExists(name) {
		resp.Rcode = dns.RcodeNameError
	}
}

func (s *Server) dnsSOA(zone string) dns.RR {
	s.dns.Lock()
	ttl := uint32(s.dns.Zone.TTL)
	z := dns.Fqdn(zone)
	primary := "ns." + z
	if zone != s.dns.Zone.Domain {
		primary = dns.Fqdn(s.dns.nameservers()[0])
	}
	s.dns.Unlock()
	return &dns.SOA{Hdr: dns.RR_Header{Name: z, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: ttl}, Ns: primary, Mbox: "hostmaster." + z, Serial: uint32(time.Now().Unix()), Refresh: 3600, Retry: 600, Expire: 86400, Minttl: ttl}
}

func (s *Server) dnsNameExists(name string) bool {
	s.dns.Lock()
	defer s.dns.Unlock()
	for _, rec := range s.dns.Records {
		if rec.Name == name || strings.HasSuffix(rec.Name, "."+name) {
			return true
		}
	}
	return false
}

func dnsRecordRR(rec dnsRecord) dns.RR {
	ttl := rec.TTL
	if ttl < 1 {
		ttl = 60
	}
	hdr := func(t uint16) dns.RR_Header {
		return dns.RR_Header{Name: dns.Fqdn(rec.Name), Rrtype: t, Class: dns.ClassINET, Ttl: uint32(ttl)}
	}
	switch rec.Type {
	case "A":
		if ip := net.ParseIP(rec.Value).To4(); ip != nil {
			return &dns.A{Hdr: hdr(dns.TypeA), A: ip}
		}
	case "AAAA":
		if ip := net.ParseIP(rec.Value); ip != nil && ip.To4() == nil {
			return &dns.AAAA{Hdr: hdr(dns.TypeAAAA), AAAA: ip}
		}
	case "CNAME":
		return &dns.CNAME{Hdr: hdr(dns.TypeCNAME), Target: dns.Fqdn(strings.ToLower(rec.Value))}
	case "TXT":
		v := rec.Value
		if len(v) > 255 {
			v = v[:255]
		}
		return &dns.TXT{Hdr: hdr(dns.TypeTXT), Txt: []string{v}}
	case "MX", "SRV", "CAA", "NS", "PTR":
		rr, err := dns.NewRR(fmt.Sprintf("%s %d IN %s %s", dns.Fqdn(rec.Name), ttl, rec.Type, rec.Value))
		if err == nil && rr != nil && dns.TypeToString[rr.Header().Rrtype] == rec.Type {
			return rr
		}
	}
	return nil
}

var dnsRDataHelp = map[string]string{
	"MX":  "MX value is \"priority host\", for example 10 mail.example.com",
	"SRV": "SRV value is \"priority weight port target\", for example 10 5 443 app.example.com",
	"CAA": "CAA value is \"flags tag \\\"value\\\"\", for example 0 issue \"letsencrypt.org\"",
	"NS":  "NS value is a nameserver hostname, for example ns1.example.com",
	"PTR": "PTR value is a hostname, for example host.example.com",
}

// dnsNormalizeRData parses value as the RDATA of typ and returns it in canonical
// presentation form with fully qualified hostnames.
func dnsNormalizeRData(name, typ, value string) (string, error) {
	if value == "" || len(value) > 255 || strings.ContainsAny(value, "\n\r;()") {
		return "", fmt.Errorf("%s", dnsRDataHelp[typ])
	}
	rr, err := dns.NewRR(fmt.Sprintf("%s 60 IN %s %s", dns.Fqdn(name), typ, value))
	if err != nil || rr == nil || dns.TypeToString[rr.Header().Rrtype] != typ {
		return "", fmt.Errorf("%s", dnsRDataHelp[typ])
	}
	out := strings.TrimSpace(strings.TrimPrefix(rr.String(), rr.Header().String()))
	switch r := rr.(type) {
	case *dns.MX:
		if !validDNSName(strings.TrimSuffix(r.Mx, ".")) {
			return "", fmt.Errorf("%s", dnsRDataHelp[typ])
		}
	case *dns.SRV:
		if r.Port == 0 || !validDNSName(strings.TrimSuffix(r.Target, ".")) {
			return "", fmt.Errorf("%s", dnsRDataHelp[typ])
		}
	case *dns.NS:
		if !validDNSName(strings.TrimSuffix(r.Ns, ".")) {
			return "", fmt.Errorf("%s", dnsRDataHelp[typ])
		}
	case *dns.PTR:
		if !validDNSName(strings.TrimSuffix(r.Ptr, ".")) {
			return "", fmt.Errorf("%s", dnsRDataHelp[typ])
		}
	case *dns.CAA:
		switch r.Tag {
		case "issue", "issuewild", "iodef":
		default:
			return "", fmt.Errorf("CAA tag must be issue, issuewild or iodef")
		}
	}
	return out, nil
}

func dnsBlockedAnswer(resp *dns.Msg, q dns.Question, mode string) {
	if mode == "sinkhole" {
		hdr := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: 300}
		switch q.Qtype {
		case dns.TypeA:
			resp.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.IPv4zero}}
			return
		case dns.TypeAAAA:
			resp.Answer = []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: net.IPv6zero}}
			return
		}
		return
	}
	resp.Rcode = dns.RcodeNameError
}

// redirectAnswer answers with the rule's IP, or a CNAME to its hostname plus the target's addresses.
func (s *Server) redirectAnswer(req, resp *dns.Msg, target string, client net.IP, cfg dnsSecurity, allowed bool) {
	q := req.Question[0]
	if ip := net.ParseIP(target); ip != nil {
		hdr := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: 60}
		if v4 := ip.To4(); v4 != nil && q.Qtype == dns.TypeA {
			resp.Answer = []dns.RR{&dns.A{Hdr: hdr, A: v4}}
		} else if ip.To4() == nil && q.Qtype == dns.TypeAAAA {
			resp.Answer = []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: ip}}
		}
		return
	}
	fq := dns.Fqdn(strings.ToLower(target))
	resp.Answer = []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: fq}}
	if q.Qtype == dns.TypeCNAME {
		return
	}
	sub := new(dns.Msg)
	sub.SetQuestion(fq, q.Qtype)
	follow := new(dns.Msg)
	follow.SetReply(sub)
	switch {
	case s.dnsIsLocal(fq):
		s.authoritativeAnswer(sub, follow, client)
	case cfg.Resolver.Enabled && allowed:
		follow = s.forwardDNS(sub, cfg)
	}
	resp.Answer = append(resp.Answer, follow.Answer...)
}

func dnsWithoutOPT(extra []dns.RR) []dns.RR {
	out := extra[:0:0]
	for _, rr := range extra {
		if rr.Header().Rrtype != dns.TypeOPT {
			out = append(out, rr)
		}
	}
	return out
}

func dnsClientSubnet(req *dns.Msg) net.IP {
	opt := req.IsEdns0()
	if opt == nil {
		return nil
	}
	for _, o := range opt.Option {
		if e, ok := o.(*dns.EDNS0_SUBNET); ok && e.Address != nil {
			return e.Address
		}
	}
	return nil
}

func addrIP(a net.Addr) net.IP {
	switch v := a.(type) {
	case *net.UDPAddr:
		return v.IP
	case *net.TCPAddr:
		return v.IP
	}
	if a == nil {
		return nil
	}
	host, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return nil
	}
	return net.ParseIP(host)
}

func (s *Server) dnsZoneDomain() string {
	s.dns.Lock()
	defer s.dns.Unlock()
	return s.dns.Zone.Domain
}

// refreshDNSThrottled keeps per-query inventory refreshes to one every two seconds.
func (s *Server) refreshDNSThrottled() {
	rt := s.dnsRT()
	now := time.Now().UnixNano()
	last := rt.lastRefresh.Load()
	if now-last < int64(2*time.Second) || !rt.lastRefresh.CompareAndSwap(last, now) {
		return
	}
	_ = s.refreshDNS()
}

func (s *Server) dnsHostEntries() []proto.DNSHost {
	_ = s.refreshDNS()
	s.dns.Lock()
	all := make([]dnsRecord, 0, len(s.dns.Records))
	for _, rec := range s.dns.Records {
		all = append(all, rec)
	}
	s.dns.Unlock()
	records := s.dnsSelectHealthy(all, false)
	byName := map[string][]dnsRecord{}
	for _, rec := range records {
		byName[rec.Name] = append(byName[rec.Name], rec)
	}
	sort.Slice(records, func(i, j int) bool { return records[i].ID < records[j].ID })
	seen := map[string]bool{}
	var out []proto.DNSHost
	for _, rec := range records {
		name, ip := rec.Name, rec.Value
		switch rec.Type {
		case "A":
		case "CNAME":
			ip = ""
			target := strings.ToLower(strings.TrimSuffix(rec.Value, "."))
			for _, t := range byName[target] {
				if t.Type == "A" {
					ip = t.Value
					break
				}
			}
		default:
			continue
		}
		if ip == "" || ip == "127.0.0.1" || ip == "::1" || seen[name+"|"+ip] {
			continue
		}
		seen[name+"|"+ip] = true
		out = append(out, proto.DNSHost{Name: name, IP: ip})
	}
	return out
}

// lookupDNS returns zone records for qname, following CNAME chains for address queries
// and applying optional health-check failover per record group.
// Names in a mirroring domain fall back to the same name in the CloFix zone.
func (s *Server) lookupDNS(qname, qtype string) []dnsRecord {
	if out := s.lookupDNSDirect(qname, qtype); len(out) > 0 {
		return out
	}
	mirrored, domain, zone := s.dnsMirrorName(canonicalCloFixName(qname))
	if mirrored == "" {
		return nil
	}
	recs := s.lookupDNSDirect(mirrored, qtype)
	for i := range recs {
		recs[i].Name = dnsRezone(recs[i].Name, zone, domain)
		if recs[i].Type == "CNAME" {
			recs[i].Value = dnsRezone(recs[i].Value, zone, domain) + "."
		}
	}
	return recs
}

func (s *Server) lookupDNSDirect(qname, qtype string) []dnsRecord {
	s.refreshDNSThrottled()
	qname = canonicalCloFixName(qname)
	s.dns.Lock()
	all := make([]dnsRecord, 0, len(s.dns.Records))
	for _, rec := range s.dns.Records {
		if dom, ok := s.dns.domainFor(rec.Name); ok && !dom.Verified {
			continue
		}
		all = append(all, rec)
	}
	s.dns.Unlock()
	sort.Slice(all, func(i, j int) bool { return all[i].ID < all[j].ID })
	all = s.dnsSelectHealthy(all, true)
	var out []dnsRecord
	for _, rec := range all {
		if rec.Name != qname {
			continue
		}
		if rec.Type == qtype || (qtype != "CNAME" && rec.Type == "CNAME") {
			out = append(out, rec)
		}
	}
	if qtype == "CNAME" {
		return out
	}
	seen := map[string]bool{}
	var followed []dnsRecord
	queue := append([]dnsRecord{}, out...)
	for len(queue) > 0 && len(followed) < 8 {
		rec := queue[0]
		queue = queue[1:]
		if rec.Type != "CNAME" {
			continue
		}
		target := strings.ToLower(strings.TrimSuffix(rec.Value, "."))
		if target == "" || seen[target] {
			continue
		}
		seen[target] = true
		for _, t := range all {
			if t.Name != target {
				continue
			}
			if t.Type == qtype || t.Type == "CNAME" {
				followed = append(followed, t)
			}
			if t.Type == "CNAME" {
				queue = append(queue, t)
			}
		}
	}
	return append(out, followed...)
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
