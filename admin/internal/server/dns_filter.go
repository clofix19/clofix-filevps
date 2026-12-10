package server

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type dnsCompiledRule struct {
	dnsFirewallRule
	any    bool
	exact  string
	suffix string
	re     *regexp.Regexp
	qtypes map[uint16]bool
	nets   []*net.IPNet
}

func (r dnsCompiledRule) label() string {
	if r.Name != "" {
		return r.Name
	}
	return r.Match
}

// compileDNSRule accepts "example.com" (exact), "*.example.com" (domain and all
// subdomains), "*" (every name) and "regex:<RE2>" (matched against the name without
// the trailing dot).
func compileDNSRule(r dnsFirewallRule) (dnsCompiledRule, error) {
	c := dnsCompiledRule{dnsFirewallRule: r, qtypes: map[uint16]bool{}}
	switch r.Action {
	case "allow", "block", "refuse", "drop", "redirect":
	default:
		return c, fmt.Errorf("action must be allow, block, refuse, drop or redirect")
	}
	m := strings.ToLower(strings.TrimSpace(r.Match))
	switch {
	case m == "":
		return c, fmt.Errorf("enter a domain, *.domain, * or regex: pattern")
	case m == "*":
		c.any = true
	case strings.HasPrefix(m, "regex:"):
		re, err := regexp.Compile(strings.TrimSpace(r.Match[len("regex:"):]))
		if err != nil {
			return c, fmt.Errorf("invalid regex: %v", err)
		}
		c.re = re
	case strings.HasPrefix(m, "*."):
		d := strings.TrimSuffix(m[2:], ".")
		if !validDNSName(d) {
			return c, fmt.Errorf("invalid domain %q", d)
		}
		c.suffix = d
	default:
		d := strings.TrimSuffix(m, ".")
		if !validDNSName(d) {
			return c, fmt.Errorf("invalid domain %q", d)
		}
		c.exact = d
	}
	for _, t := range r.QTypes {
		code, ok := dns.StringToType[strings.ToUpper(strings.TrimSpace(t))]
		if !ok {
			return c, fmt.Errorf("unknown query type %q", t)
		}
		c.qtypes[code] = true
	}
	for _, v := range r.ClientCIDRs {
		n, err := parseCIDROrIP(v)
		if err != nil {
			return c, err
		}
		c.nets = append(c.nets, n)
	}
	if r.Action == "redirect" {
		t := strings.TrimSuffix(strings.TrimSpace(r.RedirectTo), ".")
		if t == "" || (net.ParseIP(t) == nil && !validDNSName(t)) {
			return c, fmt.Errorf("redirect needs an IP address or hostname")
		}
	}
	return c, nil
}

func (r dnsCompiledRule) matches(qname string, qtype uint16, client net.IP) bool {
	name := strings.TrimSuffix(strings.ToLower(qname), ".")
	switch {
	case r.any:
	case r.re != nil:
		if !r.re.MatchString(name) {
			return false
		}
	case r.suffix != "":
		if name != r.suffix && !strings.HasSuffix(name, "."+r.suffix) {
			return false
		}
	default:
		if name != r.exact {
			return false
		}
	}
	if len(r.qtypes) > 0 && !r.qtypes[qtype] {
		return false
	}
	if len(r.nets) > 0 && !dnsIPInNets(client, r.nets) {
		return false
	}
	return true
}

func (rt *dnsRuntime) matchFirewall(qname string, qtype uint16, client net.IP) (dnsCompiledRule, bool) {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	for _, r := range rt.rules {
		if r.matches(qname, qtype, client) {
			return r, true
		}
	}
	return dnsCompiledRule{}, false
}

type dnsBlocklist struct {
	mu      sync.RWMutex
	feeds   map[string]string
	custom  map[string]bool
	allowed map[string]bool
}

func newDNSBlocklist() *dnsBlocklist {
	return &dnsBlocklist{feeds: map[string]string{}, custom: map[string]bool{}, allowed: map[string]bool{}}
}

func (b *dnsBlocklist) setCustom(block, allow []string) {
	c, a := map[string]bool{}, map[string]bool{}
	for _, d := range block {
		c[d] = true
	}
	for _, d := range allow {
		a[d] = true
	}
	b.mu.Lock()
	b.custom, b.allowed = c, a
	b.mu.Unlock()
}

func (b *dnsBlocklist) setFeeds(m map[string]string) {
	b.mu.Lock()
	b.feeds = m
	b.mu.Unlock()
}

func (b *dnsBlocklist) size() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.feeds) + len(b.custom)
}

// match checks the name and each parent domain; the custom allow list always wins.
func (b *dnsBlocklist) match(qname string) (string, bool) {
	name := strings.TrimSuffix(strings.ToLower(qname), ".")
	b.mu.RLock()
	defer b.mu.RUnlock()
	for n := name; n != ""; {
		if b.allowed[n] {
			return "", false
		}
		i := strings.IndexByte(n, '.')
		if i < 0 {
			break
		}
		n = n[i+1:]
	}
	for n := name; n != ""; {
		if b.custom[n] {
			return "custom block list", true
		}
		if src, ok := b.feeds[n]; ok {
			return src, true
		}
		i := strings.IndexByte(n, '.')
		if i < 0 {
			break
		}
		n = n[i+1:]
	}
	return "", false
}

var dnsBlocklistSkip = map[string]bool{"localhost": true, "localhost.localdomain": true, "local": true, "broadcasthost": true, "ip6-localhost": true, "ip6-loopback": true, "0.0.0.0": true}

// parseDNSBlocklist reads hosts-file ("0.0.0.0 bad.example") and plain-domain lists.
func parseDNSBlocklist(r io.Reader, max int) []string {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	out := []string{}
	seen := map[string]bool{}
	for sc.Scan() && len(out) < max {
		line := sc.Text()
		if i := strings.IndexAny(line, "#!"); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		d := f[0]
		if net.ParseIP(d) != nil {
			if len(f) < 2 {
				continue
			}
			d = f[1]
		}
		d = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(d, "*."), "."))
		if dnsBlocklistSkip[d] || seen[d] || !strings.Contains(d, ".") || net.ParseIP(d) != nil || !validDNSName(d) {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	return out
}

func (s *Server) dnsBlocklistCachePath() string {
	return filepath.Join(filepath.Dir(s.dns.file), "dns-blocklist.txt")
}

func (s *Server) loadDNSBlocklistCache() int {
	f, err := os.Open(s.dnsBlocklistCachePath())
	if err != nil {
		return 0
	}
	defer f.Close()
	m := map[string]string{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	s.dns.Lock()
	names := map[string]string{}
	enabled := map[string]bool{}
	for _, feed := range s.dns.Security.Blocklist.Feeds {
		names[feed.ID], enabled[feed.ID] = feed.Name, feed.Enabled
	}
	s.dns.Unlock()
	for sc.Scan() {
		id, domain, ok := strings.Cut(sc.Text(), "\t")
		if ok && enabled[id] {
			m[domain] = names[id]
		}
	}
	s.dnsRT().blocklist.setFeeds(m)
	return len(m)
}

func fetchDNSFeed(ctx context.Context, url string) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "CloFix-DNS/1.0")
	client := &http.Client{Timeout: 90 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return parseDNSBlocklist(io.LimitReader(resp.Body, 128<<20), 1000000), nil
}

// refreshDNSBlocklist downloads every enabled feed; a feed that fails keeps its last
// cached domains so a provider outage never empties the blocklist.
func (s *Server) refreshDNSBlocklist(ctx context.Context) {
	s.dns.Lock()
	feeds := append([]dnsFeed(nil), s.dns.Security.Blocklist.Feeds...)
	s.dns.Unlock()
	cached := map[string][]string{}
	if f, err := os.Open(s.dnsBlocklistCachePath()); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			if id, d, ok := strings.Cut(sc.Text(), "\t"); ok {
				cached[id] = append(cached[id], d)
			}
		}
		f.Close()
	}
	type result struct {
		domains []string
		err     error
	}
	results := map[string]result{}
	for _, f := range feeds {
		if !f.Enabled {
			continue
		}
		domains, err := fetchDNSFeed(ctx, f.URL)
		if err != nil {
			log.Printf("dns blocklist %s: %v", f.ID, err)
		}
		results[f.ID] = result{domains, err}
	}
	var b strings.Builder
	m := map[string]string{}
	now := time.Now().UTC()
	for i, f := range feeds {
		if !f.Enabled {
			feeds[i].Count = 0
			continue
		}
		res := results[f.ID]
		domains := res.domains
		if res.err != nil {
			domains = cached[f.ID]
			feeds[i].Error = res.err.Error()
		} else {
			feeds[i].Error = ""
			feeds[i].LastRefresh = now
		}
		feeds[i].Count = len(domains)
		for _, d := range domains {
			b.WriteString(f.ID)
			b.WriteByte('\t')
			b.WriteString(d)
			b.WriteByte('\n')
			if _, ok := m[d]; !ok {
				m[d] = f.Name
			}
		}
	}
	path := s.dnsBlocklistCachePath()
	if err := os.WriteFile(path+".tmp", []byte(b.String()), 0o600); err == nil {
		_ = os.Rename(path+".tmp", path)
	}
	s.dnsRT().blocklist.setFeeds(m)
	s.dns.Lock()
	byID := map[string]dnsFeed{}
	for _, f := range feeds {
		byID[f.ID] = f
	}
	for i, f := range s.dns.Security.Blocklist.Feeds {
		if r, ok := byID[f.ID]; ok && r.URL == f.URL {
			s.dns.Security.Blocklist.Feeds[i].Count, s.dns.Security.Blocklist.Feeds[i].LastRefresh, s.dns.Security.Blocklist.Feeds[i].Error = r.Count, r.LastRefresh, r.Error
		}
	}
	s.dns.Security.Blocklist.LastRefresh = now
	s.dns.Security.Blocklist.Count = len(m)
	_ = s.dns.save()
	s.dns.Unlock()
}

// RunDNSBlocklist loads cached feeds at start and refreshes them every refresh_hours.
func (s *Server) RunDNSBlocklist(ctx context.Context) {
	s.loadDNSBlocklistCache()
	for {
		s.dns.Lock()
		bl := s.dns.Security.Blocklist
		s.dns.Unlock()
		every := time.Duration(bl.RefreshHours) * time.Hour
		wait := time.Until(bl.LastRefresh.Add(every))
		for _, f := range bl.Feeds {
			if !f.Enabled {
				continue
			}
			if f.LastRefresh.IsZero() && f.Error == "" {
				wait = 0
			} else if retry := time.Until(bl.LastRefresh.Add(time.Hour)); f.Error != "" && retry < wait {
				wait = retry
			}
		}
		if bl.Enabled && wait <= 0 {
			if s.refreshDNSBlocklistAsync() {
				wait = every
			} else {
				wait = time.Minute
			}
		}
		if wait <= 0 || wait > every {
			wait = every
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}
