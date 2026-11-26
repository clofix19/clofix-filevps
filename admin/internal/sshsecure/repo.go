package sshsecure

import "time"

// Repository persists challenges, sessions, and access events with atomic OTP consume.
type Repository interface {
	SaveChallenge(c Challenge) error
	GetChallenge(id string) (Challenge, error)
	ListChallenges(instanceID string, statuses []string, limit int) ([]Challenge, error)
	// ConsumeOTP atomically verifies the OTP hash for a ready challenge and marks it consumed.
	// Returns the updated challenge on success.
	ConsumeOTP(challengeID, otpHash string, now time.Time) (Challenge, error)
	// RegisterOTPAttempt increments attempts; marks denied when max exceeded.
	RegisterOTPAttempt(challengeID string, now time.Time) (Challenge, error)
	AttachOTP(challengeID, otpHash, generatedBy string, otpExpires, now time.Time) (Challenge, error)
	ExpireStale(now time.Time) error

	SaveSession(s Session) error
	GetSession(id string) (Session, error)
	ListSessions(instanceID string, statuses []string, limit int) ([]Session, error)
	RevokeSession(id, reason string, now time.Time) (Session, error)
	TouchSession(id string, lastSeen, idleExpires time.Time) error

	AddEvent(e AccessEvent) error
	ListEvents(instanceID string, limit int) ([]AccessEvent, error)
	// ListEventsPage returns newest-first events for instanceID at/after since,
	// with total count for pagination (limit/offset).
	ListEventsPage(instanceID string, since time.Time, limit, offset int) (events []AccessEvent, total int, err error)
	// DeleteEventsBefore removes access events strictly older than before (retention prune).
	DeleteEventsBefore(before time.Time) (deleted int64, err error)
}
