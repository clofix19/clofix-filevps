package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

type dnsResolverConfig struct {
	Enabled           bool     `json:"enabled"`
	Upstreams         []string `json:"upstreams"`
	DNSSEC            string   `json:"dnssec"`
	AllowedClients    []string `json:"allowed_clients"`
	TrustedForwarders []string `json:"trusted_forwarders"`
	CacheSize         int      `json:"cache_size"`
}
type dnsRateLimitConfig struct {
	Enabled    bool   `json:"enabled"`
	QPSPerIP   int    `json:"qps_per_ip"`
	Burst      int    `json:"burst"`
	IPv4Prefix int    `json:"ipv4_prefix"`
	IPv6Prefix int    `json:"ipv6_prefix"`
	Action     string `json:"action"`
	Slip       int    `json:"slip"`
}
type dnsDDoSConfig struct {
	Enabled        bool `json:"enabled"`
	GlobalQPS      int  `json:"global_qps"`
	RRLPerAnswer   int  `json:"rrl_per_answer"`
	MaxUDPNoEDNS   int  `json:"max_udp_no_edns"`
	RefuseAny      bool `json:"refuse_any"`
	BanAfter       int  `json:"ban_after"`
	BanMinutes     int  `json:"ban_minutes"`
	TCPMaxConns    int  `json:"tcp_max_conns"`
	TCPPerIP       int  `json:"tcp_per_ip"`
	TCPIdleSeconds int  `json:"tcp_idle_seconds"`
	UDPWorkers     int  `json:"udp_workers"`
}
type dnsFirewallRule struct {
	ID          string   `json:"id"`
	Name        string   `json:"name,omitempty"`
	Priority    int      `json:"priority"`
	Action      string   `json:"action"`
	Match       string   `json:"match"`
	QTypes      []string `json:"qtypes,omitempty"`
	ClientCIDRs []string `json:"client_cidrs,omitempty"`
	RedirectTo  string   `json:"redirect_to,omitempty"`
	Enabled     bool     `json:"enabled"`
	Created     string   `json:"created,omitempty"`
}
type dnsFirewallConfig struct {
	Rules []dnsFirewallRule `json:"rules"`
}
type dnsFeed struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	URL         string    `json:"url"`
	Enabled     bool      `json:"enabled"`
	Count       int       `json:"count"`
	LastRefresh time.Time `json:"last_refresh,omitempty"`
	Error       string    `json:"error,omitempty"`
}

// dnsBlockEntry is one custom domain on the Malicious domains page; allow entries win over every block.
type dnsBlockEntry struct {
	ID      string    `json:"id"`
	Domain  string    `json:"domain"`
	Action  string    `json:"action"` // block | allow
	Enabled bool      `json:"enabled"`
	Note    string    `json:"note,omitempty"`
	Created time.Time `json:"created"`
	Updated time.Time `json:"updated"`
}
type dnsBlocklistConfig struct {
	Enabled bool            `json:"enabled"`
	Feeds   []dnsFeed       `json:"feeds"`
	Entries []dnsBlockEntry `json:"entries"`
	// CustomBlock and CustomAllow are the old one-domain-per-line lists, migrated into Entries.
	CustomBlock  []string  `json:"custom_block,omitempty"`
	CustomAllow  []string  `json:"custom_allow,omitempty"`
	Response     string    `json:"response"`
	RefreshHours int       `json:"refresh_hours"`
	LastRefresh  time.Time `json:"last_refresh,omitempty"`
	Count        int       `json:"count"`
}
type dnsSecurity struct {
	Resolver  dnsResolverConfig  `json:"resolver"`
	RateLimit dnsRateLimitConfig `json:"rate_limit"`
	DDoS      dnsDDoSConfig      `json:"ddos"`
	Firewall  dnsFirewallConfig  `json:"firewall"`
	Blocklist dnsBlocklistConfig `json:"blocklist"`
}

// abuse.ch now requires an auth key for its own downloads (HTTP 410 without one).
const (
	dnsURLhausLegacyURL = "https://urlhaus.abuse.ch/downloads/hostfile/"
	dnsURLhausFeedURL   = "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt"
)

var dnsDefaultFeeds = []dnsFeed{
	{ID: "urlhaus", Name: "URLhaus malware hosts (abuse.ch via malware-filter)", URL: dnsURLhausFeedURL, Enabled: true},
	{ID: "phishing-army", Name: "Phishing Army", URL: "https://phishing.army/download/phishing_army_blocklist.txt", Enabled: true},
	{ID: "stevenblack", Name: "StevenBlack unified hosts (ads + malware)", URL: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", Enabled: false},
}

func defaultDNSSecurity() dnsSecurity {
	sec := dnsSecurity{
		Resolver:  dnsResolverConfig{Enabled: true, DNSSEC: "validate"},
		RateLimit: dnsRateLimitConfig{Enabled: true},
		DDoS:      dnsDDoSConfig{Enabled: true, RefuseAny: true},
		Blocklist: dnsBlocklistConfig{Enabled: true, Feeds: append([]dnsFeed(nil), dnsDefaultFeeds...)},
	}
	normalizeDNSSecurity(&sec)
	return sec
}

func intDefault(v *int, d, lo, hi int) {
	if *v == 0 {
		*v = d
	}
	if *v < lo {
		*v = lo
	}
	if *v > hi {
		*v = hi
	}
}

// normalizeDNSSecurity fills zero values with defaults and clamps ranges; it never fails.
func normalizeDNSSecurity(sec *dnsSecurity) {
	r := &sec.Resolver
	if len(r.Upstreams) == 0 {
		r.Upstreams = []string{"1.1.1.1", "8.8.8.8"}
	}
	switch r.DNSSEC {
	case "off", "validate", "strict":
	default:
		r.DNSSEC = "validate"
	}
	if len(r.AllowedClients) == 0 {
		r.AllowedClients = []string{"127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"}
	}
	if len(r.TrustedForwarders) == 0 {
		r.TrustedForwarders = []string{"127.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "10.0.0.0/8"}
	}
	intDefault(&r.CacheSize, 10000, 100, 200000)
	rl := &sec.RateLimit
	intDefault(&rl.QPSPerIP, 50, 1, 100000)
	intDefault(&rl.Burst, 100, 1, 1000000)
	intDefault(&rl.IPv4Prefix, 24, 8, 32)
	intDefault(&rl.IPv6Prefix, 56, 16, 128)
	if rl.Action != "drop" {
		rl.Action = "slip"
	}
	if rl.Slip < 0 || rl.Slip > 10 {
		rl.Slip = 2
	}
	d := &sec.DDoS
	intDefault(&d.GlobalQPS, 5000, 10, 1000000)
	intDefault(&d.RRLPerAnswer, 10, 1, 100000)
	intDefault(&d.MaxUDPNoEDNS, 512, 512, 4096)
	intDefault(&d.BanAfter, 5, 1, 1000)
	intDefault(&d.BanMinutes, 15, 1, 1440)
	intDefault(&d.TCPMaxConns, 256, 4, 100000)
	intDefault(&d.TCPPerIP, 16, 1, 10000)
	intDefault(&d.TCPIdleSeconds, 5, 1, 120)
	intDefault(&d.UDPWorkers, 512, 8, 100000)
	b := &sec.Blocklist
	if b.Response != "sinkhole" {
		b.Response = "nxdomain"
	}
	intDefault(&b.RefreshHours, 12, 1, 168)
	if b.Entries == nil {
		b.Entries = []dnsBlockEntry{}
	}
	have := map[string]bool{}
	for _, e := range b.Entries {
		have[e.Action+"\x00"+e.Domain] = true
	}
	now := time.Now().UTC()
	for action, list := range map[string][]string{"block": b.CustomBlock, "allow": b.CustomAllow} {
		for _, dom := range dnsCleanDomains(list) {
			if !have[action+"\x00"+dom] {
				have[action+"\x00"+dom] = true
				b.Entries = append(b.Entries, dnsBlockEntry{ID: "dnsbl-" + randHex(6), Domain: dom, Action: action, Enabled: true, Created: now, Updated: now})
			}
		}
	}
	b.CustomBlock, b.CustomAllow = nil, nil
	if sec.Firewall.Rules == nil {
		sec.Firewall.Rules = []dnsFirewallRule{}
	}
	if b.Feeds == nil {
		b.Feeds = []dnsFeed{}
	}
	for i := range b.Feeds {
		if b.Feeds[i].URL == dnsURLhausLegacyURL {
			b.Feeds[i].URL, b.Feeds[i].Name, b.Feeds[i].Error = dnsURLhausFeedURL, dnsDefaultFeeds[0].Name, ""
		}
	}
}

func dnsCleanDomains(in []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, v := range in {
		v = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(v), "*."), ".")))
		if v == "" || seen[v] || !validDNSName(v) {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func parseCIDROrIP(v string) (*net.IPNet, error) {
	v = strings.TrimSpace(v)
	if !strings.Contains(v, "/") {
		ip := net.ParseIP(v)
		if ip == nil {
			return nil, fmt.Errorf("%q is not an IP or CIDR", v)
		}
		bits := 128
		if ip.To4() != nil {
			ip, bits = ip.To4(), 32
		}
		return &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}, nil
	}
	_, n, err := net.ParseCIDR(v)
	if err != nil {
		return nil, fmt.Errorf("%q is not an IP or CIDR", v)
	}
	return n, nil
}

func dnsUpstreamAddr(v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", fmt.Errorf("empty upstream")
	}
	if ip := net.ParseIP(v); ip != nil {
		return net.JoinHostPort(ip.String(), "53"), nil
	}
	host, port, err := net.SplitHostPort(v)
	if err != nil || host == "" || port == "" {
		return "", fmt.Errorf("upstream %q must be an IP or host:port", v)
	}
	return v, nil
}

// validateDNSSecurity rejects values an operator typed wrong instead of silently fixing them.
func validateDNSSecurity(sec dnsSecurity) error {
	for _, u := range sec.Resolver.Upstreams {
		if _, err := dnsUpstreamAddr(u); err != nil {
			return err
		}
	}
	if len(sec.Resolver.Upstreams) > 8 {
		return fmt.Errorf("at most 8 upstream resolvers")
	}
	switch sec.Resolver.DNSSEC {
	case "", "off", "validate", "strict":
	default:
		return fmt.Errorf("DNSSEC mode must be off, validate or strict")
	}
	for _, list := range [][]string{sec.Resolver.AllowedClients, sec.Resolver.TrustedForwarders} {
		for _, c := range list {
			if _, err := parseCIDROrIP(c); err != nil {
				return err
			}
		}
	}
	for _, c := range sec.Resolver.AllowedClients {
		if n, _ := parseCIDROrIP(c); n != nil {
			if ones, _ := n.Mask.Size(); ones == 0 {
				return fmt.Errorf("allowed clients must not include %s — that makes an open resolver", c)
			}
		}
	}
	switch sec.RateLimit.Action {
	case "", "drop", "slip":
	default:
		return fmt.Errorf("rate limit action must be drop or slip")
	}
	switch sec.Blocklist.Response {
	case "", "nxdomain", "sinkhole":
	default:
		return fmt.Errorf("blocked response must be nxdomain or sinkhole")
	}
	ids := map[string]bool{}
	for _, f := range sec.Blocklist.Feeds {
		if f.ID == "" || ids[f.ID] {
			return fmt.Errorf("each feed needs a unique id")
		}
		ids[f.ID] = true
		u, err := url.Parse(f.URL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf("feed %s needs an http(s) URL", f.ID)
		}
	}
	if len(sec.Blocklist.Feeds) > 16 {
		return fmt.Errorf("at most 16 blocklist feeds")
	}
	return nil
}

type dnsStats struct {
	Queries, Forwarded, Cached, BlockedFirewall, BlockedMalicious, RateLimited, DroppedDDoS, DNSSECSecure, DNSSECBogus, ServFail, Failovers atomic.Int64
}

type dnsEvent struct {
	At     time.Time `json:"at"`
	Client string    `json:"client"`
	Name   string    `json:"name"`
	Type   string    `json:"type"`
	Reason string    `json:"reason"`
}

type dnsRuntime struct {
	mu        sync.RWMutex
	cfg       dnsSecurity
	rules     []dnsCompiledRule
	allowed   []*net.IPNet
	trusted   []*net.IPNet
	upstreams []string

	limiter   *dnsLimiter
	blocklist *dnsBlocklist
	cache     *dnsCache
	validator *dnssecValidator
	stats     dnsStats
	inflight  atomic.Int64

	lastRefresh atomic.Int64
	refreshing  atomic.Bool

	evMu   sync.Mutex
	events []dnsEvent

	hitMu sync.Mutex
	hits  map[string]int64

	healthMu sync.Mutex
	health   map[string]dnsRecordHealth
}

func (s *Server) dnsRT() *dnsRuntime {
	s.dnsRuntimeOnce.Do(func() {
		rt := &dnsRuntime{limiter: newDNSLimiter(), blocklist: newDNSBlocklist(), cache: newDNSCache(10000), hits: map[string]int64{}, health: map[string]dnsRecordHealth{}}
		rt.validator = newDNSSECValidator(rootTrustAnchors(), rt.validatorQuery)
		s.dns.Lock()
		sec := s.dns.Security
		s.dns.Unlock()
		rt.apply(sec)
		s.dnsRuntime = rt
	})
	return s.dnsRuntime
}

func (rt *dnsRuntime) apply(sec dnsSecurity) {
	normalizeDNSSecurity(&sec)
	rules := make([]dnsCompiledRule, 0, len(sec.Firewall.Rules))
	for _, r := range sec.Firewall.Rules {
		if !r.Enabled {
			continue
		}
		if c, err := compileDNSRule(r); err == nil {
			rules = append(rules, c)
		}
	}
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].Priority < rules[j].Priority })
	parse := func(list []string) []*net.IPNet {
		out := []*net.IPNet{}
		for _, c := range list {
			if n, err := parseCIDROrIP(c); err == nil {
				out = append(out, n)
			}
		}
		return out
	}
	ups := []string{}
	for _, u := range sec.Resolver.Upstreams {
		if a, err := dnsUpstreamAddr(u); err == nil {
			ups = append(ups, a)
		}
	}
	rt.mu.Lock()
	rt.cfg, rt.rules, rt.allowed, rt.trusted, rt.upstreams = sec, rules, parse(sec.Resolver.AllowedClients), parse(sec.Resolver.TrustedForwarders), ups
	rt.mu.Unlock()
	rt.cache.setMax(sec.Resolver.CacheSize)
	var block, allow []string
	for _, e := range sec.Blocklist.Entries {
		if !e.Enabled {
			continue
		}
		if e.Action == "allow" {
			allow = append(allow, e.Domain)
		} else {
			block = append(block, e.Domain)
		}
	}
	rt.blocklist.setCustom(block, allow)
}

func (rt *dnsRuntime) config() dnsSecurity {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	return rt.cfg
}

func (rt *dnsRuntime) tcpIdle() time.Duration {
	return time.Duration(rt.config().DDoS.TCPIdleSeconds) * time.Second
}

func dnsIPInNets(ip net.IP, nets []*net.IPNet) bool {
	if ip == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (rt *dnsRuntime) clientAllowed(ip net.IP) bool {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	return dnsIPInNets(ip, rt.allowed)
}

func (rt *dnsRuntime) trustedForwarder(ip net.IP) bool {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	return dnsIPInNets(ip, rt.trusted)
}

func (rt *dnsRuntime) event(client, name, typ, reason string) {
	rt.evMu.Lock()
	defer rt.evMu.Unlock()
	rt.events = append(rt.events, dnsEvent{At: time.Now().UTC(), Client: client, Name: strings.TrimSuffix(name, "."), Type: typ, Reason: reason})
	if len(rt.events) > 200 {
		rt.events = append([]dnsEvent(nil), rt.events[len(rt.events)-200:]...)
	}
}

func (rt *dnsRuntime) recentEvents() []dnsEvent {
	rt.evMu.Lock()
	defer rt.evMu.Unlock()
	out := make([]dnsEvent, len(rt.events))
	for i := range rt.events {
		out[len(out)-1-i] = rt.events[i]
	}
	return out
}

func (rt *dnsRuntime) hitRule(id string) {
	rt.hitMu.Lock()
	rt.hits[id]++
	rt.hitMu.Unlock()
}

// limitedReply implements drop/slip: every slip-th limited UDP query gets an empty TC=1
// answer so genuine resolvers retry over TCP; the rest are dropped.
func (rt *dnsRuntime) limitedReply(req *dns.Msg, transport string, limited int, action string, slip int) (*dns.Msg, bool) {
	if transport == "tcp" {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeRefused)
		return m, true
	}
	if action == "slip" && slip > 0 && limited%slip == 0 {
		m := new(dns.Msg)
		m.SetReply(req)
		m.Truncated = true
		return m, true
	}
	return nil, false
}

func (rt *dnsRuntime) janitor() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for now := range t.C {
		rt.limiter.sweep(now)
		rt.cache.sweep(now)
	}
}

func (s *Server) requireDNSAdmin(w http.ResponseWriter, r *http.Request) bool {
	if principalFrom(r).Kind != "admin" {
		fail(w, 403, "DNS security settings are limited to platform administrators")
		return false
	}
	return true
}

func (s *Server) dnsSecurityView() map[string]any {
	s.dns.Lock()
	sec := s.dns.Security
	s.dns.Unlock()
	rt := s.dnsRT()
	rt.hitMu.Lock()
	hits := make(map[string]int64, len(rt.hits))
	for k, v := range rt.hits {
		hits[k] = v
	}
	rt.hitMu.Unlock()
	return map[string]any{
		"security":          sec,
		"rule_hits":         hits,
		"blocklist_domains": rt.blocklist.size(),
		"trust_anchors":     rootTrustAnchorStrings(),
		"refreshing":        rt.refreshing.Load(),
	}
}

func (s *Server) getDNSSecurity(w http.ResponseWriter, r *http.Request) {
	if !s.requireDNSAdmin(w, r) {
		return
	}
	writeJSON(w, 200, s.dnsSecurityView())
}

func (s *Server) saveDNSSecurity(w http.ResponseWriter, r *http.Request) {
	if !s.requireDNSAdmin(w, r) {
		return
	}
	var in dnsSecurity
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&in) != nil {
		fail(w, 400, "invalid json")
		return
	}
	if err := validateDNSSecurity(in); err != nil {
		fail(w, 400, err.Error())
		return
	}
	d := s.dns
	d.Lock()
	old := d.Security
	in.Firewall = old.Firewall
	in.Blocklist.Entries, in.Blocklist.CustomBlock, in.Blocklist.CustomAllow = old.Blocklist.Entries, nil, nil
	if in.Blocklist.Feeds == nil {
		in.Blocklist.Feeds = old.Blocklist.Feeds
	}
	prev := map[string]dnsFeed{}
	for _, f := range old.Blocklist.Feeds {
		prev[f.ID] = f
	}
	for i, f := range in.Blocklist.Feeds {
		if p, ok := prev[f.ID]; ok && p.URL == f.URL {
			in.Blocklist.Feeds[i].Count, in.Blocklist.Feeds[i].LastRefresh, in.Blocklist.Feeds[i].Error = p.Count, p.LastRefresh, p.Error
		} else {
			in.Blocklist.Feeds[i].Count, in.Blocklist.Feeds[i].LastRefresh, in.Blocklist.Feeds[i].Error = 0, time.Time{}, ""
		}
	}
	in.Blocklist.LastRefresh, in.Blocklist.Count = old.Blocklist.LastRefresh, old.Blocklist.Count
	normalizeDNSSecurity(&in)
	d.Security = in
	err := d.save()
	if err != nil {
		d.Security = old
	}
	d.Unlock()
	if err != nil {
		fail(w, 500, "could not save DNS security settings")
		return
	}
	rt := s.dnsRT()
	rt.apply(in)
	rt.cache.flush()
	s.audit(r, "dns.security.update", "dns", "success", map[string]any{"resolver": in.Resolver.Enabled, "dnssec": in.Resolver.DNSSEC, "rate_limit": in.RateLimit.Enabled, "ddos": in.DDoS.Enabled, "blocklist": in.Blocklist.Enabled})
	feedsChanged := len(prev) != len(in.Blocklist.Feeds) || in.Blocklist.Enabled && !old.Blocklist.Enabled
	for _, f := range in.Blocklist.Feeds {
		if p, ok := prev[f.ID]; !ok || p.URL != f.URL || p.Enabled != f.Enabled {
			feedsChanged = true
		}
	}
	if feedsChanged && in.Blocklist.Enabled {
		s.refreshDNSBlocklistAsync()
	}
	writeJSON(w, 200, s.dnsSecurityView())
}

func (s *Server) mutateDNSFirewall(w http.ResponseWriter, r *http.Request, action string, fn func(rules []dnsFirewallRule) ([]dnsFirewallRule, int, error)) {
	if !s.requireDNSAdmin(w, r) {
		return
	}
	d := s.dns
	d.Lock()
	old := d.Security.Firewall.Rules
	next, code, err := fn(append([]dnsFirewallRule(nil), old...))
	if err != nil {
		d.Unlock()
		fail(w, code, err.Error())
		return
	}
	d.Security.Firewall.Rules = next
	if err = d.save(); err != nil {
		d.Security.Firewall.Rules = old
		d.Unlock()
		fail(w, 500, "could not save DNS firewall rules")
		return
	}
	sec := d.Security
	d.Unlock()
	s.dnsRT().apply(sec)
	s.audit(r, action, "dns", "success", map[string]any{"rules": len(next)})
	writeJSON(w, 200, s.dnsSecurityView())
}

func decodeDNSRule(w http.ResponseWriter, r *http.Request) (dnsFirewallRule, bool) {
	var in dnsFirewallRule
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in) != nil {
		fail(w, 400, "invalid json")
		return in, false
	}
	in.Action = strings.ToLower(strings.TrimSpace(in.Action))
	in.Match = strings.TrimSpace(in.Match)
	in.Name = strings.TrimSpace(in.Name)
	in.RedirectTo = strings.TrimSpace(in.RedirectTo)
	if len(in.Name) > 80 {
		fail(w, 400, "rule name is too long")
		return in, false
	}
	if _, err := compileDNSRule(in); err != nil {
		fail(w, 400, err.Error())
		return in, false
	}
	return in, true
}

func (s *Server) createDNSFirewallRule(w http.ResponseWriter, r *http.Request) {
	in, ok := decodeDNSRule(w, r)
	if !ok {
		return
	}
	in.ID = "dnsfw-" + randHex(6)
	in.Created = time.Now().UTC().Format(time.RFC3339)
	s.mutateDNSFirewall(w, r, "dns.firewall.create", func(rules []dnsFirewallRule) ([]dnsFirewallRule, int, error) {
		if len(rules) >= 1000 {
			return nil, 409, fmt.Errorf("DNS firewall is limited to 1000 rules")
		}
		return append(rules, in), 0, nil
	})
}

func (s *Server) updateDNSFirewallRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	in, ok := decodeDNSRule(w, r)
	if !ok {
		return
	}
	s.mutateDNSFirewall(w, r, "dns.firewall.update", func(rules []dnsFirewallRule) ([]dnsFirewallRule, int, error) {
		for i := range rules {
			if rules[i].ID == id {
				in.ID, in.Created = id, rules[i].Created
				rules[i] = in
				return rules, 0, nil
			}
		}
		return nil, 404, fmt.Errorf("DNS firewall rule not found")
	})
}

func (s *Server) deleteDNSFirewallRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.mutateDNSFirewall(w, r, "dns.firewall.delete", func(rules []dnsFirewallRule) ([]dnsFirewallRule, int, error) {
		for i := range rules {
			if rules[i].ID == id {
				return append(rules[:i], rules[i+1:]...), 0, nil
			}
		}
		return nil, 404, fmt.Errorf("DNS firewall rule not found")
	})
}

func (s *Server) refreshDNSBlocklistNow(w http.ResponseWriter, r *http.Request) {
	if !s.requireDNSAdmin(w, r) {
		return
	}
	started := s.refreshDNSBlocklistAsync()
	s.audit(r, "dns.blocklist.refresh", "dns", "success", nil)
	writeJSON(w, 202, map[string]any{"refreshing": true, "started": started})
}

func (s *Server) refreshDNSBlocklistAsync() bool {
	rt := s.dnsRT()
	if !rt.refreshing.CompareAndSwap(false, true) {
		return false
	}
	go func() {
		defer rt.refreshing.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		s.refreshDNSBlocklist(ctx)
	}()
	return true
}

func (s *Server) getDNSActivity(w http.ResponseWriter, r *http.Request) {
	if !s.requireDNSAdmin(w, r) {
		return
	}
	rt := s.dnsRT()
	st := &rt.stats
	writeJSON(w, 200, map[string]any{
		"counters": map[string]int64{
			"queries": st.Queries.Load(), "forwarded": st.Forwarded.Load(), "cached": st.Cached.Load(),
			"blocked_firewall": st.BlockedFirewall.Load(), "blocked_malicious": st.BlockedMalicious.Load(),
			"rate_limited": st.RateLimited.Load(), "dropped_ddos": st.DroppedDDoS.Load(),
			"dnssec_secure": st.DNSSECSecure.Load(), "dnssec_bogus": st.DNSSECBogus.Load(),
			"servfail": st.ServFail.Load(), "failovers": st.Failovers.Load(),
		},
		"events":            rt.recentEvents(),
		"bans":              rt.limiter.bansList(time.Now()),
		"cache_entries":     rt.cache.size(),
		"blocklist_domains": rt.blocklist.size(),
		"health":            s.dnsHealthView(),
		"refreshing":        rt.refreshing.Load(),
	})
}

func (s *Server) deleteDNSBan(w http.ResponseWriter, r *http.Request) {
	if !s.requireDNSAdmin(w, r) {
		return
	}
	ip := strings.TrimSpace(r.PathValue("ip"))
	if !s.dnsRT().limiter.unban(ip) {
		fail(w, 404, "IP is not banned")
		return
	}
	s.audit(r, "dns.ban.remove", ip, "success", nil)
	writeJSON(w, 200, map[string]any{"unbanned": ip})
}

// dnsResolverForWorkers tells workers whether guests should use the CloFix resolver.
func (s *Server) dnsResolverForWorkers() string {
	if s.dns == nil {
		return ""
	}
	s.dns.Lock()
	on := s.dns.Security.Resolver.Enabled
	s.dns.Unlock()
	if !on {
		return ""
	}
	return envOr("CLOFIX_DNS_RESOLVER_ADDR", "auto")
}
