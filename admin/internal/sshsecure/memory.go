package sshsecure

import (
	"sync"
	"sync/atomic"
	"time"
)

// Memory is an in-process transactional repository (tests / non-postgres builds).
type Memory struct {
	mu         sync.Mutex
	challenges map[string]Challenge
	sessions   map[string]Session
	events     []AccessEvent
	eventSeq   atomic.Int64
}

func NewMemory() *Memory {
	return &Memory{challenges: map[string]Challenge{}, sessions: map[string]Session{}}
}

func (m *Memory) SaveChallenge(c Challenge) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.challenges[c.ID] = c
	return nil
}

func (m *Memory) GetChallenge(id string) (Challenge, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.challenges[id]
	if !ok {
		return Challenge{}, ErrNotFound
	}
	return c, nil
}

func (m *Memory) ListChallenges(instanceID string, statuses []string, limit int) ([]Challenge, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	allow := map[string]bool{}
	for _, s := range statuses {
		allow[s] = true
	}
	out := make([]Challenge, 0)
	for _, c := range m.challenges {
		if c.InstanceID != instanceID {
			continue
		}
		if len(allow) > 0 && !allow[c.Status] {
			continue
		}
		out = append(out, c)
	}
	sortChallengesNewest(out)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *Memory) AttachOTP(challengeID, otpHash, generatedBy string, otpExpires, now time.Time) (Challenge, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.challenges[challengeID]
	if !ok {
		return Challenge{}, ErrNotFound
	}
	if c.ExpiresAt.Before(now) || c.Status == StatusExpired || c.Status == StatusConsumed || c.Status == StatusDenied {
		return Challenge{}, ErrExpired
	}
	if c.Status != StatusPending && c.Status != StatusOTPReady {
		return Challenge{}, ErrConflict
	}
	c.OTPHash = otpHash
	c.OTPGeneratedBy = generatedBy
	t := now
	c.OTPGeneratedAt = &t
	c.OTPExpiresAt = &otpExpires
	c.Status = StatusOTPReady
	c.Attempts = 0
	c.UpdatedAt = now
	m.challenges[c.ID] = c
	return c, nil
}

func (m *Memory) ConsumeOTP(challengeID, otpHash string, now time.Time) (Challenge, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.challenges[challengeID]
	if !ok {
		return Challenge{}, ErrNotFound
	}
	if c.Status == StatusConsumed {
		return Challenge{}, ErrConsumed
	}
	if c.ExpiresAt.Before(now) || c.Status == StatusExpired || c.Status == StatusDenied {
		return Challenge{}, ErrExpired
	}
	if c.Status != StatusOTPReady || c.OTPHash == "" || c.OTPExpiresAt == nil || c.OTPExpiresAt.Before(now) {
		return Challenge{}, ErrInvalidOTP
	}
	if c.OTPHash != otpHash {
		return Challenge{}, ErrInvalidOTP
	}
	c.Status = StatusConsumed
	t := now
	c.ConsumedAt = &t
	c.OTPHash = "" // wipe after consume
	c.UpdatedAt = now
	m.challenges[c.ID] = c
	return c, nil
}

func (m *Memory) RegisterOTPAttempt(challengeID string, now time.Time) (Challenge, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.challenges[challengeID]
	if !ok {
		return Challenge{}, ErrNotFound
	}
	c.Attempts++
	c.UpdatedAt = now
	if c.Attempts >= c.MaxAttempts {
		c.Status = StatusDenied
	}
	m.challenges[c.ID] = c
	return c, nil
}

func (m *Memory) ExpireStale(now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, c := range m.challenges {
		otpTimedOut := c.Status == StatusOTPReady && c.OTPExpiresAt != nil && !c.OTPExpiresAt.After(now)
		chalTimedOut := (c.Status == StatusPending || c.Status == StatusOTPReady) && !c.ExpiresAt.After(now)
		if otpTimedOut || chalTimedOut {
			c.Status = StatusExpired
			c.OTPHash = ""
			c.UpdatedAt = now
			m.challenges[id] = c
		}
	}
	for id, s := range m.sessions {
		if s.Status != StatusActive {
			continue
		}
		if s.ExpiresAt.Before(now) {
			s.Status = StatusExpired
			t := now
			s.RevokedAt = &t
			s.RevokeReason = "expired"
			m.sessions[id] = s
			continue
		}
		if s.IdleExpiresAt.Before(now) {
			s.Status = StatusIdleEnded
			t := now
			s.RevokedAt = &t
			s.RevokeReason = "idle_timeout"
			m.sessions[id] = s
		}
	}
	return nil
}

func (m *Memory) SaveSession(s Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[s.ID] = s
	return nil
}

func (m *Memory) GetSession(id string) (Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok {
		return Session{}, ErrNotFound
	}
	return s, nil
}

func (m *Memory) ListSessions(instanceID string, statuses []string, limit int) ([]Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	allow := map[string]bool{}
	for _, s := range statuses {
		allow[s] = true
	}
	out := make([]Session, 0)
	for _, s := range m.sessions {
		if s.InstanceID != instanceID {
			continue
		}
		if len(allow) > 0 && !allow[s.Status] {
			continue
		}
		out = append(out, s)
	}
	sortSessionsNewest(out)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *Memory) RevokeSession(id, reason string, now time.Time) (Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok {
		return Session{}, ErrNotFound
	}
	if s.Status != StatusActive {
		return s, ErrConflict
	}
	s.Status = StatusRevoked
	t := now
	s.RevokedAt = &t
	s.RevokeReason = reason
	m.sessions[id] = s
	return s, nil
}

func (m *Memory) TouchSession(id string, lastSeen, idleExpires time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok {
		return ErrNotFound
	}
	if s.Status != StatusActive {
		return ErrConflict
	}
	s.LastSeenAt = lastSeen
	s.IdleExpiresAt = idleExpires
	m.sessions[id] = s
	return nil
}

func (m *Memory) AddEvent(e AccessEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e.ID = m.eventSeq.Add(1)
	if e.At.IsZero() {
		e.At = time.Now().UTC()
	}
	m.events = append(m.events, e)
	return nil
}

func (m *Memory) ListEvents(instanceID string, limit int) ([]AccessEvent, error) {
	events, _, err := m.ListEventsPage(instanceID, time.Time{}, limit, 0)
	return events, err
}

func (m *Memory) ListEventsPage(instanceID string, since time.Time, limit, offset int) ([]AccessEvent, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if limit <= 0 {
		limit = 20
	}
	if offset < 0 {
		offset = 0
	}
	matched := make([]AccessEvent, 0)
	for i := len(m.events) - 1; i >= 0; i-- {
		e := m.events[i]
		if e.InstanceID != instanceID {
			continue
		}
		if !since.IsZero() && e.At.Before(since) {
			continue
		}
		matched = append(matched, e)
	}
	total := len(matched)
	if offset >= total {
		return []AccessEvent{}, total, nil
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return matched[offset:end], total, nil
}

func (m *Memory) DeleteEventsBefore(before time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	keep := m.events[:0]
	var deleted int64
	for _, e := range m.events {
		if e.At.Before(before) {
			deleted++
			continue
		}
		keep = append(keep, e)
	}
	m.events = keep
	return deleted, nil
}

func sortChallengesNewest(list []Challenge) {
	for i := 0; i < len(list); i++ {
		for j := i + 1; j < len(list); j++ {
			if list[j].CreatedAt.After(list[i].CreatedAt) {
				list[i], list[j] = list[j], list[i]
			}
		}
	}
}

func sortSessionsNewest(list []Session) {
	for i := 0; i < len(list); i++ {
		for j := i + 1; j < len(list); j++ {
			if list[j].CreatedAt.After(list[i].CreatedAt) {
				list[i], list[j] = list[j], list[i]
			}
		}
	}
}
