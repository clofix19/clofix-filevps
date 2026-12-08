package connectx

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"time"
)

var (
	ErrLoginRequired = errors.New("username and password required")
	ErrBadLogin      = errors.New("invalid username or password")
)

type sessionLogin struct {
	Username  string
	PassHash  string
	ExpiresAt time.Time
	Used      bool
}

type loginStore struct {
	mu   sync.Mutex
	byID map[string]*sessionLogin
}

func (s *Service) logins() *loginStore {
	if s.login == nil {
		s.login = &loginStore{byID: map[string]*sessionLogin{}}
	}
	return s.login
}

func hashSessionPassword(pw string) string {
	sum := sha256.Sum256([]byte(pw))
	return hex.EncodeToString(sum[:])
}

// SetSessionLogin stores one-time display credentials for a ConnectX session.
func (s *Service) SetSessionLogin(sessionID, username, password string, expiresAt time.Time) {
	sessionID = strings.TrimSpace(sessionID)
	username = strings.TrimSpace(username)
	if sessionID == "" || username == "" || password == "" {
		return
	}
	st := s.logins()
	st.mu.Lock()
	defer st.mu.Unlock()
	st.byID[sessionID] = &sessionLogin{
		Username:  username,
		PassHash:  hashSessionPassword(password),
		ExpiresAt: expiresAt,
	}
}

// VerifySessionLogin checks username/password for connect. Consumes on success.
func (s *Service) VerifySessionLogin(sessionID, username, password string) error {
	sessionID = strings.TrimSpace(sessionID)
	username = strings.TrimSpace(username)
	password = strings.TrimSpace(password)
	if sessionID == "" || username == "" || password == "" {
		return ErrLoginRequired
	}
	st := s.logins()
	st.mu.Lock()
	defer st.mu.Unlock()
	rec := st.byID[sessionID]
	if rec == nil {
		return ErrBadLogin
	}
	now := time.Now().UTC()
	if rec.Used || (!rec.ExpiresAt.IsZero() && now.After(rec.ExpiresAt)) {
		delete(st.byID, sessionID)
		return ErrBadLogin
	}
	userOK := subtle.ConstantTimeCompare([]byte(rec.Username), []byte(username)) == 1
	passOK := subtle.ConstantTimeCompare([]byte(rec.PassHash), []byte(hashSessionPassword(password))) == 1
	if !userOK || !passOK {
		return ErrBadLogin
	}
	rec.Used = true
	delete(st.byID, sessionID)
	return nil
}
