// Package sshsecure implements CloFix Secure SSH Access: pending challenges,
// single-use dashboard OTPs, authorized admin sessions, and audit events.
package sshsecure

import (
	"errors"
	"time"
)

var (
	ErrNotFound       = errors.New("not found")
	ErrConflict       = errors.New("conflict")
	ErrDenied         = errors.New("access denied")
	ErrExpired        = errors.New("expired")
	ErrConsumed       = errors.New("already consumed")
	ErrInvalidOTP     = errors.New("invalid otp")
	ErrOTPNotReady    = errors.New("otp not generated yet")
	ErrAttemptsExceed = errors.New("otp attempts exceeded")
	ErrRateLimited    = errors.New("rate limited")
	ErrFailClosed     = errors.New("authentication unavailable")
)

const (
	StatusPending   = "pending"
	StatusOTPReady  = "otp_ready"
	StatusConsumed  = "consumed"
	StatusExpired   = "expired"
	StatusDenied    = "denied"
	StatusActive    = "active"
	StatusRevoked   = "revoked"
	StatusIdleEnded = "idle_ended"

	DefaultOTPTTL       = 2 * time.Minute
	DefaultChallengeTTL = 5 * time.Minute
	DefaultSessionTTL   = 8 * time.Hour // safety ceiling; ConnectX does not hard-kill active shells by wall clock
	DefaultIdleTTL      = 15 * time.Minute
	MaxOTPAttempts      = 3
	OTPDigits           = 6

	// ConnectX OTP policy (CISP): 8 digits, 5 minutes, max 5 attempts.
	ConnectXOTPDigits  = 8
	ConnectXOTPTTL     = 5 * time.Minute
	ConnectXMaxAttempts = 5
)

// Challenge is a pending SSH authentication after primary key/password success.
type Challenge struct {
	ID             string     `json:"id"`
	AccountID      string     `json:"account_id,omitempty"`
	InstanceID     string     `json:"instance_id"`
	WorkerID       string     `json:"worker_id,omitempty"`
	Username       string     `json:"username"`
	SourceIP       string     `json:"source_ip"`
	KeyFingerprint string     `json:"key_fingerprint,omitempty"`
	AuthMethod     string     `json:"auth_method"`
	Status         string     `json:"status"`
	Attempts       int        `json:"attempts"`
	MaxAttempts    int        `json:"max_attempts"`
	OTPHash        string     `json:"-"`
	OTPExpiresAt   *time.Time `json:"otp_expires_at,omitempty"`
	OTPGeneratedBy string     `json:"otp_generated_by,omitempty"`
	OTPGeneratedAt *time.Time `json:"otp_generated_at,omitempty"`
	SessionID      string     `json:"session_id,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	ExpiresAt      time.Time  `json:"expires_at"`
	ConsumedAt     *time.Time `json:"consumed_at,omitempty"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// Session is an authorized administrative SSH session with write-layer access.
type Session struct {
	ID             string     `json:"id"`
	AccountID      string     `json:"account_id,omitempty"`
	InstanceID     string     `json:"instance_id"`
	WorkerID       string     `json:"worker_id,omitempty"`
	ChallengeID    string     `json:"challenge_id"`
	Username       string     `json:"username"`
	SourceIP       string     `json:"source_ip"`
	KeyFingerprint string     `json:"key_fingerprint,omitempty"`
	AuthorizedBy   string     `json:"authorized_by"`
	WriteLayer     string     `json:"write_layer"`
	Status         string     `json:"status"`
	CreatedAt      time.Time  `json:"created_at"`
	LastSeenAt     time.Time  `json:"last_seen_at"`
	ExpiresAt      time.Time  `json:"expires_at"`
	IdleExpiresAt  time.Time  `json:"idle_expires_at"`
	RevokedAt      *time.Time `json:"revoked_at,omitempty"`
	RevokeReason   string     `json:"revoke_reason,omitempty"`
	// ConnectX / Zero Trust extras
	AccessMinutes  int        `json:"access_minutes,omitempty"`   // JIT window used
	RelaySessionID string     `json:"relay_session_id,omitempty"` // live tunnel for kill switch
}

// AccessEvent is a security audit row (never contains plaintext OTP/passwords).
type AccessEvent struct {
	ID          int64     `json:"id"`
	At          time.Time `json:"at"`
	AccountID   string    `json:"account_id,omitempty"`
	InstanceID  string    `json:"instance_id"`
	ChallengeID string    `json:"challenge_id,omitempty"`
	SessionID   string    `json:"session_id,omitempty"`
	Actor       string    `json:"actor"`
	Action      string    `json:"action"`
	Result      string    `json:"result"`
	SourceIP    string    `json:"source_ip,omitempty"`
	Detail      string    `json:"detail,omitempty"`
	PrevHash    string    `json:"prev_hash,omitempty"`
	EventHash   string    `json:"event_hash,omitempty"`
}

// PublicChallenge is a dashboard-safe view (no OTP material).
type PublicChallenge struct {
	ID             string     `json:"id"`
	InstanceID     string     `json:"instance_id"`
	Username       string     `json:"username"`
	SourceIP       string     `json:"source_ip"`
	KeyFingerprint string     `json:"key_fingerprint,omitempty"`
	AuthMethod     string     `json:"auth_method"`
	Status         string     `json:"status"`
	Attempts       int        `json:"attempts"`
	MaxAttempts    int        `json:"max_attempts"`
	OTPExpiresAt   *time.Time `json:"otp_expires_at,omitempty"`
	OTPGeneratedBy string     `json:"otp_generated_by,omitempty"`
	HasOTP         bool       `json:"has_otp"`
	CreatedAt      time.Time  `json:"created_at"`
	ExpiresAt      time.Time  `json:"expires_at"`
}

func (c Challenge) Public() PublicChallenge {
	return PublicChallenge{
		ID: c.ID, InstanceID: c.InstanceID, Username: c.Username, SourceIP: c.SourceIP,
		KeyFingerprint: c.KeyFingerprint, AuthMethod: c.AuthMethod, Status: c.Status,
		Attempts: c.Attempts, MaxAttempts: c.MaxAttempts, OTPExpiresAt: c.OTPExpiresAt,
		OTPGeneratedBy: c.OTPGeneratedBy, HasOTP: c.OTPHash != "" && c.Status == StatusOTPReady,
		CreatedAt: c.CreatedAt, ExpiresAt: c.ExpiresAt,
	}
}

// AccessRow is a unified Administrative sessions row (authorized session or failed challenge).
type AccessRow struct {
	ID         string     `json:"id"`
	Kind       string     `json:"kind"`   // session | challenge
	Status     string     `json:"status"` // active | revoked | Unauthorized | Expired | …
	Username   string     `json:"username"`
	SourceIP   string     `json:"source_ip"`
	AuthMethod string     `json:"auth_method,omitempty"`
	WriteLayer string     `json:"write_layer,omitempty"`
	Attempts   int        `json:"attempts,omitempty"`
	At         time.Time  `json:"at"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
}

// DisplayStatus maps internal challenge/session status for the dashboard.
func DisplayStatus(kind, status string) string {
	if kind == "challenge" {
		switch status {
		case StatusDenied:
			return "Unauthorized"
		case StatusExpired:
			return "Expired"
		case StatusPending, StatusOTPReady:
			return status
		}
	}
	if kind == "session" {
		switch status {
		case StatusExpired, StatusIdleEnded:
			return "Expired"
		case StatusRevoked:
			return "revoked"
		case StatusActive:
			return "active"
		}
	}
	return status
}
