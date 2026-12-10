package server

import (
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type dnsBucket struct {
	tokens  float64
	last    time.Time
	limited int
}

// take refills at rate tokens/s up to burst and spends one token.
func (b *dnsBucket) take(now time.Time, rate, burst float64) bool {
	if b.last.IsZero() {
		b.tokens, b.last = burst, now
	}
	if dt := now.Sub(b.last).Seconds(); dt > 0 {
		b.tokens += dt * rate
		if b.tokens > burst {
			b.tokens = burst
		}
		b.last = now
	}
	if b.tokens >= 1 {
		b.tokens--
		return true
	}
	b.limited++
	return false
}

type dnsBan struct {
	IP     string    `json:"ip"`
	Until  time.Time `json:"until"`
	Reason string    `json:"reason"`
}

type dnsLimiter struct {
	mu         sync.Mutex
	perClient  map[string]*dnsBucket
	rrl        map[string]*dnsBucket
	global     dnsBucket
	violations map[string][]time.Time
	bans       map[string]time.Time
	tcpTotal   int
	tcpPerIP   map[string]int
}

func newDNSLimiter() *dnsLimiter {
	return &dnsLimiter{perClient: map[string]*dnsBucket{}, rrl: map[string]*dnsBucket{}, violations: map[string][]time.Time{}, bans: map[string]time.Time{}, tcpPerIP: map[string]int{}}
}

func (l *dnsLimiter) allowGlobal(now time.Time, qps float64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.global.take(now, qps, qps)
}

// allowClient returns false when the client network is over its rate; limited counts
// consecutive limited queries so callers can slip every Nth one.
func (l *dnsLimiter) allowClient(key string, now time.Time, rate, burst float64) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.perClient[key]
	if b == nil {
		if len(l.perClient) > 200000 {
			return true, 0
		}
		b = &dnsBucket{}
		l.perClient[key] = b
	}
	if b.take(now, rate, burst) {
		b.limited = 0
		return true, 0
	}
	return false, b.limited
}

func (l *dnsLimiter) allowRRL(key string, now time.Time, rate float64) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.rrl[key]
	if b == nil {
		if len(l.rrl) > 200000 {
			return true, 0
		}
		b = &dnsBucket{}
		l.rrl[key] = b
	}
	if b.take(now, rate, rate) {
		b.limited = 0
		return true, 0
	}
	return false, b.limited
}

// violation records at most one violation per second per IP and bans the IP once
// it has `after` violations inside one minute. It reports whether a new ban started.
func (l *dnsLimiter) violation(ip string, now time.Time, after int, banFor time.Duration) bool {
	if ip == "" {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if until, ok := l.bans[ip]; ok && now.Before(until) {
		return false
	}
	list := l.violations[ip]
	if n := len(list); n > 0 && now.Sub(list[n-1]) < time.Second {
		return false
	}
	kept := list[:0]
	for _, t := range list {
		if now.Sub(t) < time.Minute {
			kept = append(kept, t)
		}
	}
	kept = append(kept, now)
	if len(kept) >= after {
		delete(l.violations, ip)
		l.bans[ip] = now.Add(banFor)
		return true
	}
	l.violations[ip] = kept
	return false
}

func (l *dnsLimiter) banned(ip string, now time.Time) bool {
	if ip == "" {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	until, ok := l.bans[ip]
	if !ok {
		return false
	}
	if now.After(until) {
		delete(l.bans, ip)
		return false
	}
	return true
}

func (l *dnsLimiter) unban(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.bans[ip]; !ok {
		return false
	}
	delete(l.bans, ip)
	delete(l.violations, ip)
	return true
}

func (l *dnsLimiter) bansList(now time.Time) []dnsBan {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := []dnsBan{}
	for ip, until := range l.bans {
		if now.Before(until) {
			out = append(out, dnsBan{IP: ip, Until: until.UTC(), Reason: "rate limit exceeded repeatedly"})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Until.After(out[j].Until) })
	return out
}

func (l *dnsLimiter) sweep(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, b := range l.perClient {
		if now.Sub(b.last) > 2*time.Minute {
			delete(l.perClient, k)
		}
	}
	for k, b := range l.rrl {
		if now.Sub(b.last) > 2*time.Minute {
			delete(l.rrl, k)
		}
	}
	for ip, until := range l.bans {
		if now.After(until) {
			delete(l.bans, ip)
		}
	}
	for ip, list := range l.violations {
		if len(list) == 0 || now.Sub(list[len(list)-1]) > time.Minute {
			delete(l.violations, ip)
		}
	}
}

func (l *dnsLimiter) tcpOpen(ip string, max, perIP int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.tcpTotal >= max || l.tcpPerIP[ip] >= perIP {
		return false
	}
	l.tcpTotal++
	l.tcpPerIP[ip]++
	return true
}

func (l *dnsLimiter) tcpClose(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.tcpTotal--
	if l.tcpPerIP[ip]--; l.tcpPerIP[ip] <= 0 {
		delete(l.tcpPerIP, ip)
	}
}

// dnsClientKey aggregates clients into networks (/24 and /56 by default) so one
// attacker cannot dodge the limit by rotating addresses inside a subnet.
func dnsClientKey(ip net.IP, v4, v6 int) string {
	if v := ip.To4(); v != nil {
		return v.Mask(net.CIDRMask(v4, 32)).String() + "/" + strconv.Itoa(v4)
	}
	return ip.Mask(net.CIDRMask(v6, 128)).String() + "/" + strconv.Itoa(v6)
}

// dnsRRLKey groups identical answers; NXDOMAIN is keyed by the parent domain so a
// random-subdomain flood against one zone shares a single bucket.
func dnsRRLKey(ip net.IP, qname string, rcode, v4, v6 int) string {
	name := strings.TrimSuffix(strings.ToLower(qname), ".")
	if rcode == 3 {
		labels := strings.Split(name, ".")
		if len(labels) > 2 {
			name = "*." + strings.Join(labels[len(labels)-2:], ".")
		}
	}
	return dnsClientKey(ip, v4, v6) + "|" + name + "|" + strconv.Itoa(rcode)
}

type dnsLimitListener struct {
	net.Listener
	rt *dnsRuntime
}

func (l *dnsLimitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		cfg := l.rt.config()
		ip := ""
		if a := addrIP(c.RemoteAddr()); a != nil {
			ip = a.String()
		}
		if !cfg.DDoS.Enabled {
			return c, nil
		}
		if l.rt.limiter.banned(ip, time.Now()) || !l.rt.limiter.tcpOpen(ip, cfg.DDoS.TCPMaxConns, cfg.DDoS.TCPPerIP) {
			l.rt.stats.DroppedDDoS.Add(1)
			_ = c.Close()
			continue
		}
		return &dnsLimitConn{Conn: c, release: func() { l.rt.limiter.tcpClose(ip) }}, nil
	}
}

type dnsLimitConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *dnsLimitConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}
