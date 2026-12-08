package connectx

import (
	"errors"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	ErrIPBlocked = errors.New("ip temporarily blocked")
)

// IPBlock is a ConnectX client IP lockout after repeated invalid pairing keys.
type IPBlock struct {
	IP           string    `json:"ip"`
	InstanceID   string    `json:"instance_id,omitempty"`
	Failures     int       `json:"failures"`      // fails toward next lock (0–2)
	Strike       int       `json:"strike"`        // completed lockouts: 1→15m, 2→30m, 3+→1h
	BlockedUntil time.Time `json:"blocked_until"` // zero = not blocked
	LastFailAt   time.Time `json:"last_fail_at"`
	CreatedAt    time.Time `json:"created_at"`
}

type lockoutState struct {
	mu   sync.Mutex
	byIP map[string]*IPBlock
}

func (s *Service) lockouts() *lockoutState {
	if s.lock == nil {
		s.lock = &lockoutState{byIP: map[string]*IPBlock{}}
	}
	return s.lock
}

func lockDuration(strike int) time.Duration {
	switch {
	case strike <= 1:
		return 15 * time.Minute
	case strike == 2:
		return 30 * time.Minute
	default:
		return time.Hour
	}
}

// CheckIPBlocked returns ErrIPBlocked when the client IP is in a lockout window.
func (s *Service) CheckIPBlocked(ip string) (*IPBlock, error) {
	ip = normalizeIP(ip)
	if ip == "" || ip == "unknown" {
		return nil, nil
	}
	st := s.lockouts()
	st.mu.Lock()
	defer st.mu.Unlock()
	b := st.byIP[ip]
	if b == nil {
		return nil, nil
	}
	now := time.Now().UTC()
	if b.BlockedUntil.After(now) {
		cp := *b
		return &cp, ErrIPBlocked
	}
	return nil, nil
}

// NotePairFail records an invalid pairing key attempt and may escalate lockout.
// Escalation: every 3 fails → strike N with 15m / 30m / 1h.
func (s *Service) NotePairFail(ip, instanceID string) *IPBlock {
	return s.NotePairFailPolicy(ip, instanceID, 3, 0)
}

// NotePairFailPolicy applies Zero Trust fail-threshold / lockout-duration.
// lockMinutes <= 0 keeps strike-based escalation (15m / 30m / 1h).
func (s *Service) NotePairFailPolicy(ip, instanceID string, threshold, lockMinutes int) *IPBlock {
	ip = normalizeIP(ip)
	if ip == "" || ip == "unknown" {
		return nil
	}
	if threshold <= 0 {
		threshold = 3
	}
	st := s.lockouts()
	st.mu.Lock()
	defer st.mu.Unlock()
	now := time.Now().UTC()
	b := st.byIP[ip]
	if b == nil {
		b = &IPBlock{IP: ip, CreatedAt: now}
		st.byIP[ip] = b
	}
	if instanceID != "" {
		b.InstanceID = instanceID
	}
	b.LastFailAt = now
	if b.BlockedUntil.After(now) {
		cp := *b
		return &cp
	}
	b.Failures++
	if b.Failures >= threshold {
		b.Failures = 0
		b.Strike++
		if lockMinutes > 0 {
			b.BlockedUntil = now.Add(time.Duration(lockMinutes) * time.Minute)
		} else {
			b.BlockedUntil = now.Add(lockDuration(b.Strike))
		}
	}
	cp := *b
	return &cp
}

// ClearPairFails resets fail counter after a successful pair (does not clear active admin lock).
func (s *Service) ClearPairFails(ip string) {
	ip = normalizeIP(ip)
	st := s.lockouts()
	st.mu.Lock()
	defer st.mu.Unlock()
	b := st.byIP[ip]
	if b == nil {
		return
	}
	now := time.Now().UTC()
	if b.BlockedUntil.After(now) {
		return
	}
	b.Failures = 0
}

// AllowIP clears ConnectX lockout for an IP (admin action).
func (s *Service) AllowIP(ip string) bool {
	ip = normalizeIP(ip)
	st := s.lockouts()
	st.mu.Lock()
	defer st.mu.Unlock()
	if _, ok := st.byIP[ip]; !ok {
		return false
	}
	delete(st.byIP, ip)
	return true
}

// ListBlockedIPs returns active / recent ConnectX IP lockouts for the admin UI.
func (s *Service) ListBlockedIPs(instanceID string) []IPBlock {
	st := s.lockouts()
	st.mu.Lock()
	defer st.mu.Unlock()
	now := time.Now().UTC()
	out := make([]IPBlock, 0, len(st.byIP))
	for _, b := range st.byIP {
		if b == nil {
			continue
		}
		// Keep active blocks and rows with recent fails (last 24h).
		active := b.BlockedUntil.After(now) || b.Failures > 0 || now.Sub(b.LastFailAt) < 24*time.Hour
		if !active {
			continue
		}
		_ = instanceID // platform-wide list on every ConnectX panel
		out = append(out, *b)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].BlockedUntil.Equal(out[j].BlockedUntil) {
			return out[i].LastFailAt.After(out[j].LastFailAt)
		}
		return out[i].BlockedUntil.After(out[j].BlockedUntil)
	})
	return out
}

func normalizeIP(ip string) string {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return ""
	}
	// Strip :port if present from some proxies.
	if i := lastColonHost(ip); i >= 0 {
		host := ip[:i]
		if host != "" && looksIPv4(host) {
			return host
		}
	}
	return ip
}

func lastColonHost(s string) int {
	// Only for IPv4:port — leave [IPv6] alone.
	if len(s) > 0 && s[0] == '[' {
		return -1
	}
	idx := -1
	for i := 0; i < len(s); i++ {
		if s[i] == ':' {
			idx = i
		}
	}
	return idx
}

func looksIPv4(s string) bool {
	dots := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			dots++
		}
	}
	return dots == 3
}

// RemainingBlock returns human duration left on a block.
func RemainingBlock(b *IPBlock) time.Duration {
	if b == nil {
		return 0
	}
	d := time.Until(b.BlockedUntil)
	if d < 0 {
		return 0
	}
	return d.Round(time.Second)
}
