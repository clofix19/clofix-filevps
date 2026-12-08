// Package connectx persists ConnectX pairing keys for the Secure SSH panel.
package connectx

import (
	"os"
	"strings"
	"sync"
	"time"

	"github.com/clofix/connectx/pairing"
)

// Repository stores pairing records keyed by token hash / instance.
type Repository interface {
	Save(r pairing.Record) error
	Get(id string) (pairing.Record, error)
	GetByTokenHash(hash string) (pairing.Record, error)
	ListByInstance(instanceID string, limit int) ([]pairing.Record, error)
	MarkPending(id, challengeID string, now time.Time) (pairing.Record, error)
	MarkUsed(id string, now time.Time) (pairing.Record, error)
	Delete(id string) error
	// ExpireStale marks/removes expired keys. Returns number deleted.
	ExpireStale(now time.Time) (deleted int, err error)
}

// Pepper returns the pairing HMAC pepper (shared with SSH OTP pepper when unset).
func Pepper() string {
	if v := strings.TrimSpace(os.Getenv("CLOFIX_CONNECTX_PEPPER")); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv("CLOFIX_SSH_OTP_PEPPER")); v != "" {
		return v
	}
	return "clofix-connectx-dev-pepper"
}

// AdminRoute is the discovery route embedded in CF-… keys (UPPER+digits, e.g. C9X1).
func AdminRoute() string {
	if v := strings.TrimSpace(os.Getenv("CLOFIX_CONNECTX_ADMIN_ROUTE")); v != "" {
		return pairing.NormalizeRoute(v)
	}
	return pairing.DefaultRoute
}

// Memory is an in-process pairing store.
type Memory struct {
	mu   sync.Mutex
	byID map[string]pairing.Record
}

func NewMemory() *Memory {
	return &Memory{byID: map[string]pairing.Record{}}
}

func (m *Memory) Save(r pairing.Record) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.byID[r.ID] = r
	return nil
}

func (m *Memory) Get(id string) (pairing.Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.byID[id]
	if !ok {
		return pairing.Record{}, pairing.ErrNotFound
	}
	r.RefreshStatus(time.Now().UTC())
	return r, nil
}

func (m *Memory) GetByTokenHash(hash string) (pairing.Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	for _, r := range m.byID {
		if r.TokenHash == hash {
			r.RefreshStatus(now)
			return r, nil
		}
	}
	return pairing.Record{}, pairing.ErrNotFound
}

func (m *Memory) ListByInstance(instanceID string, limit int) ([]pairing.Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	out := make([]pairing.Record, 0)
	for _, r := range m.byID {
		if r.InstanceID != instanceID {
			continue
		}
		r.RefreshStatus(now)
		out = append(out, r)
	}
	// newest first
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j].CreatedAt.After(out[i].CreatedAt) {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *Memory) MarkPending(id, challengeID string, now time.Time) (pairing.Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.byID[id]
	if !ok {
		return pairing.Record{}, pairing.ErrNotFound
	}
	r.RefreshStatus(now)
	if r.Status == "expired" || now.After(r.ExpiresAt) {
		r.Status = "expired"
		m.byID[id] = r
		return pairing.Record{}, pairing.ErrExpired
	}
	// One-time: only an unused key may start a login.
	if r.Status != "unused" {
		return pairing.Record{}, pairing.ErrUsed
	}
	r.Status = "pending"
	r.ChallengeID = challengeID
	r.UsedAt = &now
	r.KeyDisplay = "" // burn plaintext; cannot Show/reuse
	m.byID[id] = r
	return r, nil
}

func (m *Memory) MarkUsed(id string, now time.Time) (pairing.Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.byID[id]
	if !ok {
		return pairing.Record{}, pairing.ErrNotFound
	}
	r.Status = "used"
	r.UsedAt = &now
	r.KeyDisplay = ""
	m.byID[id] = r
	return r, nil
}

func (m *Memory) Delete(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.byID[id]; !ok {
		return pairing.ErrNotFound
	}
	delete(m.byID, id)
	return nil
}

func (m *Memory) ExpireStale(now time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for id, r := range m.byID {
		if r.Status == "expired" || now.After(r.ExpiresAt) {
			delete(m.byID, id)
			n++
		}
	}
	return n, nil
}
