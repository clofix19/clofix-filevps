package server

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type dnsCacheEntry struct {
	msg     *dns.Msg
	stored  time.Time
	expires time.Time
	secure  bool
}

type dnsCache struct {
	mu    sync.Mutex
	items map[string]dnsCacheEntry
	max   int
}

func newDNSCache(max int) *dnsCache { return &dnsCache{items: map[string]dnsCacheEntry{}, max: max} }

func dnsCacheKey(q dns.Question) string {
	return strings.ToLower(q.Name) + "|" + dns.TypeToString[q.Qtype] + "|" + dns.ClassToString[q.Qclass]
}

func (c *dnsCache) setMax(n int) {
	c.mu.Lock()
	c.max = n
	c.mu.Unlock()
}

func (c *dnsCache) get(key string, now time.Time) (dnsCacheEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.items[key]
	if !ok || now.After(e.expires) {
		return dnsCacheEntry{}, false
	}
	return e, true
}

func (c *dnsCache) put(key string, e dnsCacheEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.items) >= c.max {
		now := time.Now()
		for k, v := range c.items {
			if now.After(v.expires) {
				delete(c.items, k)
			}
		}
		for k := range c.items {
			if len(c.items) < c.max {
				break
			}
			delete(c.items, k)
		}
	}
	c.items[key] = e
}

func (c *dnsCache) sweep(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, v := range c.items {
		if now.After(v.expires) {
			delete(c.items, k)
		}
	}
}

func (c *dnsCache) flush() {
	c.mu.Lock()
	c.items = map[string]dnsCacheEntry{}
	c.mu.Unlock()
}

func (c *dnsCache) size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.items)
}

// dnsCacheTTL is the smallest TTL in the answer, or the SOA minimum for negative
// answers, capped at one hour (negative answers at five minutes).
func dnsCacheTTL(m *dns.Msg) time.Duration {
	if m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError {
		return 0
	}
	min := uint32(3600)
	found := false
	for _, rr := range m.Answer {
		if t := rr.Header().Ttl; !found || t < min {
			min, found = t, true
		}
	}
	if !found {
		min = 0
		for _, rr := range m.Ns {
			if soa, ok := rr.(*dns.SOA); ok {
				min = soa.Minttl
				if soa.Hdr.Ttl < min {
					min = soa.Hdr.Ttl
				}
			}
		}
		if min > 300 {
			min = 300
		}
	}
	if min > 3600 {
		min = 3600
	}
	return time.Duration(min) * time.Second
}

func (rt *dnsRuntime) exchange(m *dns.Msg) (*dns.Msg, error) {
	rt.mu.RLock()
	ups := append([]string(nil), rt.upstreams...)
	rt.mu.RUnlock()
	if len(ups) == 0 {
		return nil, fmt.Errorf("no upstream resolvers configured")
	}
	udp := &dns.Client{Net: "udp", Timeout: 2 * time.Second, UDPSize: 1232}
	tcp := &dns.Client{Net: "tcp", Timeout: 3 * time.Second}
	var last error
	for _, up := range ups {
		resp, _, err := udp.Exchange(m, up)
		if err == nil && resp != nil && resp.Truncated {
			resp, _, err = tcp.Exchange(m, up)
		}
		if err == nil && resp != nil && resp.Rcode != dns.RcodeServerFailure && resp.Rcode != dns.RcodeRefused {
			return resp, nil
		}
		if err == nil {
			err = fmt.Errorf("upstream %s answered %s", up, dns.RcodeToString[resp.Rcode])
			last = err
			if resp.Rcode == dns.RcodeServerFailure {
				continue
			}
		}
		last = err
	}
	return nil, last
}

// validatorQuery fetches DNSSEC material with CD set so upstream validation never
// hides the records we verify ourselves.
func (rt *dnsRuntime) validatorQuery(name string, qtype uint16) (*dns.Msg, error) {
	q := dns.Question{Name: dns.Fqdn(strings.ToLower(name)), Qtype: qtype, Qclass: dns.ClassINET}
	key := "v|" + dnsCacheKey(q)
	if e, ok := rt.cache.get(key, time.Now()); ok {
		return e.msg.Copy(), nil
	}
	m := new(dns.Msg)
	m.SetQuestion(q.Name, qtype)
	m.RecursionDesired = true
	m.CheckingDisabled = true
	m.SetEdns0(1232, true)
	resp, err := rt.exchange(m)
	if err != nil {
		return nil, err
	}
	ttl := dnsCacheTTL(resp)
	if ttl < 30*time.Second {
		ttl = 30 * time.Second
	}
	rt.cache.put(key, dnsCacheEntry{msg: resp.Copy(), stored: time.Now(), expires: time.Now().Add(ttl)})
	return resp, nil
}

// forwardDNS resolves names outside the local zone via the upstreams and validates
// DNSSEC unless it is off or the client set CD.
func (s *Server) forwardDNS(req *dns.Msg, cfg dnsSecurity) *dns.Msg {
	rt := s.dnsRT()
	q := req.Question[0]
	now := time.Now()
	do := false
	if opt := req.IsEdns0(); opt != nil {
		do = opt.Do()
	}
	validate := cfg.Resolver.DNSSEC != "off" && !req.CheckingDisabled
	key := dnsCacheKey(q)
	if !validate {
		key = "cd|" + key
	}
	var upstream *dns.Msg
	secure := false
	if e, ok := rt.cache.get(key, now); ok {
		rt.stats.Cached.Add(1)
		upstream, secure = e.msg.Copy(), e.secure
		age := uint32(now.Sub(e.stored).Seconds())
		for _, sec := range [][]dns.RR{upstream.Answer, upstream.Ns} {
			for _, rr := range sec {
				if h := rr.Header(); h.Ttl > age {
					h.Ttl -= age
				} else {
					h.Ttl = 0
				}
			}
		}
	} else {
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(q.Name), q.Qtype)
		m.Question[0].Qclass = q.Qclass
		m.RecursionDesired = true
		m.CheckingDisabled = cfg.Resolver.DNSSEC != "off"
		m.SetEdns0(1232, true)
		resp, err := rt.exchange(m)
		rt.stats.Forwarded.Add(1)
		if err != nil {
			rt.stats.ServFail.Add(1)
			out := new(dns.Msg)
			out.SetRcode(req, dns.RcodeServerFailure)
			out.RecursionAvailable = true
			return out
		}
		if validate {
			status, reason := rt.validator.validate(resp, q, cfg.Resolver.DNSSEC == "strict")
			switch status {
			case dnssecBogus:
				rt.stats.DNSSECBogus.Add(1)
				rt.stats.ServFail.Add(1)
				rt.event("", q.Name, dns.TypeToString[q.Qtype], "DNSSEC bogus: "+reason)
				out := new(dns.Msg)
				out.SetRcode(req, dns.RcodeServerFailure)
				out.RecursionAvailable = true
				return out
			case dnssecSecure:
				secure = true
				rt.stats.DNSSECSecure.Add(1)
			}
		}
		resp.Extra = dnsWithoutOPT(resp.Extra)
		if ttl := dnsCacheTTL(resp); ttl > 0 {
			rt.cache.put(key, dnsCacheEntry{msg: resp.Copy(), stored: now, expires: now.Add(ttl), secure: secure})
		}
		upstream = resp
	}
	out := new(dns.Msg)
	out.SetReply(req)
	out.Rcode = upstream.Rcode
	out.RecursionAvailable = true
	out.CheckingDisabled = req.CheckingDisabled
	out.AuthenticatedData = secure
	out.Answer, out.Ns, out.Extra = upstream.Answer, upstream.Ns, dnsWithoutOPT(upstream.Extra)
	if !do {
		out.Answer = dnsStripDNSSEC(out.Answer, q.Qtype)
		out.Ns = dnsStripDNSSEC(out.Ns, q.Qtype)
		out.Extra = dnsStripDNSSEC(out.Extra, q.Qtype)
	}
	return out
}

func dnsStripDNSSEC(rrs []dns.RR, qtype uint16) []dns.RR {
	out := rrs[:0:0]
	for _, rr := range rrs {
		switch t := rr.Header().Rrtype; t {
		case dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3:
			if t != qtype {
				continue
			}
		}
		out = append(out, rr)
	}
	return out
}
