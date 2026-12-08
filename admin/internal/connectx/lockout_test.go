package connectx

import (
	"testing"
	"time"
)

func TestIPLockoutEscalation(t *testing.T) {
	s := NewService(NewMemory(), nil)
	ip := "203.0.113.9"

	for i := 0; i < 2; i++ {
		b := s.NotePairFail(ip, "vps-1")
		if b.BlockedUntil.After(time.Now()) {
			t.Fatalf("should not block yet on fail %d", i+1)
		}
	}
	b := s.NotePairFail(ip, "vps-1")
	if !b.BlockedUntil.After(time.Now()) {
		t.Fatal("expected 15m block after 3 fails")
	}
	if b.Strike != 1 {
		t.Fatalf("strike=%d", b.Strike)
	}
	if _, err := s.CheckIPBlocked(ip); err != ErrIPBlocked {
		t.Fatalf("expected ErrIPBlocked, got %v", err)
	}

	// Simulate expiry of first block, then another 3 fails → 30m.
	st := s.lockouts()
	st.mu.Lock()
	st.byIP[ip].BlockedUntil = time.Now().UTC().Add(-time.Second)
	st.mu.Unlock()

	for i := 0; i < 3; i++ {
		b = s.NotePairFail(ip, "vps-1")
	}
	if b.Strike != 2 {
		t.Fatalf("strike=%d want 2", b.Strike)
	}
	remain := RemainingBlock(b)
	if remain < 25*time.Minute || remain > 30*time.Minute {
		t.Fatalf("expected ~30m remain, got %v", remain)
	}

	if !s.AllowIP(ip) {
		t.Fatal("allow failed")
	}
	if _, err := s.CheckIPBlocked(ip); err != nil {
		t.Fatalf("after allow: %v", err)
	}
}
