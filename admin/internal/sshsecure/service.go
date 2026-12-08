package sshsecure

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Policy configures challenge/OTP/session lifetimes.
type Policy struct {
	OTPTTL       time.Duration
	ChallengeTTL time.Duration
	SessionTTL   time.Duration
	IdleTTL      time.Duration
	MaxAttempts  int
}

func DefaultPolicy() Policy {
	return Policy{
		OTPTTL: DefaultOTPTTL, ChallengeTTL: DefaultChallengeTTL,
		SessionTTL: DefaultSessionTTL, IdleTTL: DefaultIdleTTL, MaxAttempts: MaxOTPAttempts,
	}
}

// Service is the Secure SSH Access control-plane engine.
type Service struct {
	Repo   Repository
	Policy Policy

	rateMu   sync.Mutex
	hits     map[string][]time.Time
	auditMu  sync.Mutex
	lastHash string
}

func NewService(repo Repository) *Service {
	if repo == nil {
		repo = NewMemory()
	}
	return &Service{Repo: repo, Policy: DefaultPolicy(), hits: map[string][]time.Time{}}
}

func (s *Service) policy() Policy {
	p := s.Policy
	if p.OTPTTL <= 0 {
		p.OTPTTL = DefaultOTPTTL
	}
	if p.ChallengeTTL <= 0 {
		p.ChallengeTTL = DefaultChallengeTTL
	}
	if p.SessionTTL <= 0 {
		p.SessionTTL = DefaultSessionTTL
	}
	if p.IdleTTL <= 0 {
		p.IdleTTL = DefaultIdleTTL
	}
	if p.MaxAttempts <= 0 {
		p.MaxAttempts = MaxOTPAttempts
	}
	return p
}

func (s *Service) rateLimited(bucket string, limit int, window time.Duration) bool {
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	now := time.Now()
	cut := now.Add(-window)
	keep := s.hits[bucket][:0]
	for _, t := range s.hits[bucket] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	if keep == nil {
		keep = []time.Time{}
	}
	s.hits[bucket] = keep
	return len(keep) >= limit
}

func (s *Service) noteHit(bucket string) {
	s.rateMu.Lock()
	s.hits[bucket] = append(s.hits[bucket], time.Now())
	s.rateMu.Unlock()
}

// CreateChallenge records a pending SSH auth after primary key/password success.
// Reuses an existing pending/otp_ready challenge for the same instance+user+source
// so dashboard OTP still matches after SSH password retries.
func (s *Service) CreateChallenge(accountID, instanceID, workerID, username, sourceIP, keyFP, authMethod string) (Challenge, error) {
	_ = s.Repo.ExpireStale(time.Now().UTC())
	p := s.policy()
	now := time.Now().UTC()
	user := normalizeUser(username)
	if existing, err := s.Repo.ListChallenges(instanceID, []string{StatusPending, StatusOTPReady}, 20); err == nil {
		for _, c := range existing {
			if c.Username == user && c.SourceIP == sourceIP && c.ExpiresAt.After(now) {
				if workerID != "" && c.WorkerID == "" {
					c.WorkerID = workerID
					c.UpdatedAt = now
					_ = s.Repo.SaveChallenge(c)
				}
				return c, nil
			}
		}
	}
	bucket := "chal:" + instanceID + ":" + sourceIP
	if s.rateLimited(bucket, 20, time.Minute) {
		_ = s.audit(accountID, instanceID, "", "", "worker", "ssh.challenge.create", "rate_limited", sourceIP, map[string]any{"username": username})
		return Challenge{}, ErrRateLimited
	}
	s.noteHit(bucket)
	id, err := newID("ssch-")
	if err != nil {
		return Challenge{}, err
	}
	c := Challenge{
		ID: id, AccountID: accountID, InstanceID: instanceID, WorkerID: workerID,
		Username: user, SourceIP: sourceIP, KeyFingerprint: keyFP,
		AuthMethod: authMethod, Status: StatusPending, Attempts: 0, MaxAttempts: p.MaxAttempts,
		CreatedAt: now, ExpiresAt: now.Add(p.ChallengeTTL), UpdatedAt: now,
	}
	if err := s.Repo.SaveChallenge(c); err != nil {
		return Challenge{}, err
	}
	_ = s.audit(accountID, instanceID, c.ID, "", "worker", "ssh.challenge.create", "pending", sourceIP, map[string]any{
		"username": c.Username, "auth_method": authMethod, "key_fingerprint": keyFP,
	})
	return c, nil
}

// GenerateOTP issues a single-use OTP for a pending challenge (dashboard only).
// Returns plaintext OTP once; only the keyed hash is stored.
func (s *Service) GenerateOTP(challengeID, actorID, accountID, instanceID string) (code string, c Challenge, err error) {
	return s.GenerateOTPWithPolicy(challengeID, actorID, accountID, instanceID, 0, 0)
}

// GenerateOTPWithPolicy applies ConnectX Zero Trust OTP expiry / attempt limits (0 = defaults).
func (s *Service) GenerateOTPWithPolicy(challengeID, actorID, accountID, instanceID string, otpMinutes, maxAttempts int) (code string, c Challenge, err error) {
	_ = s.Repo.ExpireStale(time.Now().UTC())
	bucket := "otpgen:" + actorID + ":" + instanceID
	if s.rateLimited(bucket, 10, time.Minute) {
		return "", Challenge{}, ErrRateLimited
	}
	s.noteHit(bucket)

	chal, err := s.Repo.GetChallenge(challengeID)
	if err != nil {
		return "", Challenge{}, err
	}
	if chal.InstanceID != instanceID || (accountID != "" && chal.AccountID != "" && chal.AccountID != accountID) {
		return "", Challenge{}, ErrDenied
	}
	now := time.Now().UTC()
	if chal.ExpiresAt.Before(now) || chal.Status == StatusExpired || chal.Status == StatusConsumed || chal.Status == StatusDenied {
		return "", Challenge{}, ErrExpired
	}
	if chal.Status != StatusPending && chal.Status != StatusOTPReady {
		return "", Challenge{}, ErrConflict
	}
	digits := OTPDigits
	otpTTL := s.policy().OTPTTL
	if strings.EqualFold(chal.AuthMethod, "connectx") {
		digits = 8
		otpTTL = 5 * time.Minute
		switch otpMinutes {
		case 2, 5, 10:
			otpTTL = time.Duration(otpMinutes) * time.Minute
		}
		wantAttempts := 5
		if maxAttempts == 3 || maxAttempts == 5 {
			wantAttempts = maxAttempts
		} else if chal.MaxAttempts == 3 || chal.MaxAttempts == 5 {
			wantAttempts = chal.MaxAttempts
		}
		if chal.MaxAttempts != wantAttempts {
			chal.MaxAttempts = wantAttempts
			_ = s.Repo.SaveChallenge(chal)
		}
	}
	code, hash, err := GenerateOTPDigits(digits)
	if err != nil {
		return "", Challenge{}, err
	}
	otpExp := now.Add(otpTTL)
	chal, err = s.Repo.AttachOTP(challengeID, hash, actorID, otpExp, now)
	if err != nil {
		return "", Challenge{}, err
	}
	_ = s.audit(chal.AccountID, chal.InstanceID, chal.ID, "", actorID, "ssh.otp.generate", "ok", "", map[string]any{
		"otp_expires_at": otpExp, "username": chal.Username, "source_ip": chal.SourceIP,
	})
	return code, chal, nil
}

// VerifyAndAuthorize validates the OTP, consumes it atomically, and creates a session.
func (s *Service) VerifyAndAuthorize(challengeID, otp, workerID string) (Session, Challenge, error) {
	_ = s.Repo.ExpireStale(time.Now().UTC())
	chal, err := s.Repo.GetChallenge(challengeID)
	if err != nil {
		return Session{}, Challenge{}, err
	}
	if workerID != "" && chal.WorkerID != "" && chal.WorkerID != workerID {
		_ = s.audit(chal.AccountID, chal.InstanceID, chal.ID, "", "worker", "ssh.otp.verify", "worker_mismatch", chal.SourceIP, nil)
		return Session{}, Challenge{}, ErrDenied
	}
	bucket := "otpverify:" + chal.InstanceID + ":" + chal.SourceIP
	if s.rateLimited(bucket, 30, time.Minute) {
		return Session{}, Challenge{}, ErrRateLimited
	}
	s.noteHit(bucket)

	now := time.Now().UTC()
	if chal.Status == StatusConsumed {
		_ = s.audit(chal.AccountID, chal.InstanceID, chal.ID, "", "worker", "ssh.otp.verify", "reuse", chal.SourceIP, nil)
		return Session{}, Challenge{}, ErrConsumed
	}
	if chal.ExpiresAt.Before(now) || chal.Status == StatusExpired || chal.Status == StatusDenied {
		reason := "expired"
		if chal.Status == StatusDenied {
			reason = "Unauthorized"
		} else if chal.Status == StatusExpired {
			reason = "Expired"
		}
		_ = s.audit(chal.AccountID, chal.InstanceID, chal.ID, "", "worker", "ssh.otp.verify", reason, chal.SourceIP, nil)
		return Session{}, chal, ErrExpired
	}
	if chal.Status != StatusOTPReady || chal.OTPHash == "" || chal.OTPExpiresAt == nil {
		chal, _ = s.Repo.RegisterOTPAttempt(challengeID, now)
		_ = s.audit(chal.AccountID, chal.InstanceID, chal.ID, "", "worker", "ssh.otp.verify", "otp_not_ready", chal.SourceIP, map[string]any{"attempts": chal.Attempts})
		if chal.Status == StatusDenied {
			return Session{}, chal, ErrAttemptsExceed
		}
		return Session{}, chal, ErrOTPNotReady
	}
	if chal.OTPExpiresAt.Before(now) {
		chal.Status = StatusExpired
		chal.OTPHash = ""
		chal.UpdatedAt = now
		_ = s.Repo.SaveChallenge(chal)
		_ = s.audit(chal.AccountID, chal.InstanceID, chal.ID, "", "worker", "ssh.otp.verify", "Expired", chal.SourceIP, map[string]any{"reason": "otp_expired"})
		return Session{}, chal, ErrExpired
	}
	if !MatchOTP(otp, chal.OTPHash) {
		chal, _ = s.Repo.RegisterOTPAttempt(challengeID, now)
		_ = s.audit(chal.AccountID, chal.InstanceID, chal.ID, "", "worker", "ssh.otp.verify", "Unauthorized", chal.SourceIP, map[string]any{"attempts": chal.Attempts})
		if chal.Status == StatusDenied {
			_ = s.audit(chal.AccountID, chal.InstanceID, chal.ID, "", "worker", "ssh.otp.verify", "Unauthorized", chal.SourceIP, map[string]any{"attempts": chal.Attempts, "final": true})
			return Session{}, chal, ErrAttemptsExceed
		}
		return Session{}, chal, ErrInvalidOTP
	}

	hash := HashOTP(otp)
	chal, err = s.Repo.ConsumeOTP(challengeID, hash, now)
	if err != nil {
		_ = s.audit(chal.AccountID, chal.InstanceID, challengeID, "", "worker", "ssh.otp.verify", err.Error(), chal.SourceIP, nil)
		return Session{}, Challenge{}, err
	}

	sid, err := newID("sshs-")
	if err != nil {
		return Session{}, Challenge{}, err
	}
	p := s.policy()
	sess := Session{
		ID: sid, AccountID: chal.AccountID, InstanceID: chal.InstanceID, WorkerID: chal.WorkerID,
		ChallengeID: chal.ID, Username: chal.Username, SourceIP: chal.SourceIP,
		KeyFingerprint: chal.KeyFingerprint, AuthorizedBy: chal.OTPGeneratedBy,
		WriteLayer: "authorized", Status: StatusActive,
		CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(p.SessionTTL), IdleExpiresAt: now.Add(p.IdleTTL),
	}
	if err := s.Repo.SaveSession(sess); err != nil {
		return Session{}, Challenge{}, err
	}
	chal.SessionID = sess.ID
	chal.UpdatedAt = now
	_ = s.Repo.SaveChallenge(chal)
	_ = s.audit(chal.AccountID, chal.InstanceID, chal.ID, sess.ID, chal.OTPGeneratedBy, "ssh.session.authorize", "ok", chal.SourceIP, map[string]any{
		"username": chal.Username, "write_layer": "authorized",
	})
	return sess, chal, nil
}

// RevokeSession terminates an authorized session.
func (s *Service) RevokeSession(sessionID, actor, reason string) (Session, error) {
	now := time.Now().UTC()
	sess, err := s.Repo.RevokeSession(sessionID, reason, now)
	if err != nil {
		return Session{}, err
	}
	_ = s.audit(sess.AccountID, sess.InstanceID, sess.ChallengeID, sess.ID, actor, "ssh.session.revoke", "ok", sess.SourceIP, map[string]any{"reason": reason})
	return sess, nil
}

// ApplyIdle sets the idle logout window (5/10/15/30 minutes).
func (s *Service) ApplyIdle(sessionID string, idleMinutes int) (Session, error) {
	return s.ApplySessionWindows(sessionID, idleMinutes, 0)
}

// ApplySessionWindows sets idle TTL and optional hard max duration (minutes; 0 = SessionTTL ceiling only).
func (s *Service) ApplySessionWindows(sessionID string, idleMinutes, maxDurationMinutes int) (Session, error) {
	now := time.Now().UTC()
	sess, err := s.Repo.GetSession(sessionID)
	if err != nil {
		return Session{}, err
	}
	if sess.Status != StatusActive {
		return Session{}, ErrConflict
	}
	switch idleMinutes {
	case 5, 10, 15, 30:
	default:
		idleMinutes = 15
	}
	sess.AccessMinutes = idleMinutes // stores idle minutes for TouchSession
	idle := time.Duration(idleMinutes) * time.Minute
	sess.IdleExpiresAt = now.Add(idle)
	sess.LastSeenAt = now
	if maxDurationMinutes > 0 {
		sess.ExpiresAt = now.Add(time.Duration(maxDurationMinutes) * time.Minute)
	} else if sess.ExpiresAt.Before(now) || sess.ExpiresAt.Before(sess.IdleExpiresAt) {
		sess.ExpiresAt = now.Add(s.policy().SessionTTL)
	}
	if err := s.Repo.SaveSession(sess); err != nil {
		return Session{}, err
	}
	_ = s.audit(sess.AccountID, sess.InstanceID, sess.ChallengeID, sess.ID, "system", "ssh.session.idle", "ok", sess.SourceIP, map[string]any{
		"idle_minutes": idleMinutes, "max_duration_minutes": maxDurationMinutes, "idle_expires_at": sess.IdleExpiresAt,
	})
	return sess, nil
}

// ApplyJIT is retained for older callers; maps to ApplyIdle.
func (s *Service) ApplyJIT(sessionID string, accessMinutes int) (Session, error) {
	return s.ApplyIdle(sessionID, accessMinutes)
}

// BindRelaySession records the live relay tunnel id for emergency kill.
func (s *Service) BindRelaySession(sessionID, relaySessionID string) (Session, error) {
	sess, err := s.Repo.GetSession(sessionID)
	if err != nil {
		return Session{}, err
	}
	if sess.Status != StatusActive {
		return Session{}, ErrConflict
	}
	sess.RelaySessionID = strings.TrimSpace(relaySessionID)
	if err := s.Repo.SaveSession(sess); err != nil {
		return Session{}, err
	}
	return sess, nil
}

// TouchSession extends idle timeout for an active session.
func (s *Service) TouchSession(sessionID string) error {
	now := time.Now().UTC()
	sess, err := s.Repo.GetSession(sessionID)
	if err != nil {
		return err
	}
	if sess.Status != StatusActive {
		return ErrConflict
	}
	if sess.ExpiresAt.Before(now) || sess.IdleExpiresAt.Before(now) {
		_, _ = s.Repo.RevokeSession(sessionID, "expired", now)
		return ErrExpired
	}
	idle := s.policy().IdleTTL
	if sess.AccessMinutes > 0 {
		idle = time.Duration(sess.AccessMinutes) * time.Minute
	}
	return s.Repo.TouchSession(sessionID, now, now.Add(idle))
}

// GetSession returns a session after expire sweep.
func (s *Service) GetSession(id string) (Session, error) {
	_ = s.Repo.ExpireStale(time.Now().UTC())
	return s.Repo.GetSession(id)
}

// History retention and page size for Secure SSH access events.
const (
	HistoryRetention = 30 * 24 * time.Hour
	HistoryPageSize  = 20
)

// StatusBundle is the dashboard Secure SSH Access payload.
type StatusBundle struct {
	Enabled              bool              `json:"enabled"`
	Protection           string            `json:"ssh_protection_status"`
	Pending              []PublicChallenge `json:"pending_challenges"`
	ActiveSessions       []Session         `json:"active_sessions"`
	AdministrativeAccess []AccessRow       `json:"administrative_sessions"`
	WriteLayerStatus     string            `json:"write_layer_status"`
	FailedAttempts       int               `json:"failed_attempts"`
	History              []AccessEvent     `json:"access_history,omitempty"` // deprecated; use HistoryPage
	OTPTTLSeconds        int               `json:"otp_ttl_seconds"`
	SessionTTLSeconds    int               `json:"session_ttl_seconds"`
	IdleTTLSeconds       int               `json:"idle_ttl_seconds"`
	HistoryRetentionDays int               `json:"history_retention_days"`
	HistoryPageSize      int               `json:"history_page_size"`
	// ConnectXPairing is filled by the HTTP layer (every CF-… key for this VPS).
	ConnectXPairing      any               `json:"connectx_pairing,omitempty"`
}

// HistoryPage is a paginated slice of access events (last retention window).
type HistoryPage struct {
	Events        []AccessEvent `json:"events"`
	Total         int           `json:"total"`
	Page          int           `json:"page"`
	Pages         int           `json:"pages"`
	Limit         int           `json:"limit"`
	RetentionDays int           `json:"retention_days"`
	Since         time.Time     `json:"since"`
}

func (s *Service) pruneHistory(now time.Time) {
	_, _ = s.Repo.DeleteEventsBefore(now.Add(-HistoryRetention))
}

func (s *Service) InstanceStatus(instanceID string, enabled bool) (StatusBundle, error) {
	now := time.Now().UTC()
	_ = s.Repo.ExpireStale(now)
	s.pruneHistory(now)
	p := s.policy()
	pending, err := s.Repo.ListChallenges(instanceID, []string{StatusPending, StatusOTPReady}, 20)
	if err != nil {
		return StatusBundle{}, err
	}
	pub := make([]PublicChallenge, 0, len(pending))
	for _, c := range pending {
		// Defensive: OTP past TTL must not stay Pending (ExpireStale should have cleared these).
		if c.Status == StatusOTPReady && c.OTPExpiresAt != nil && !c.OTPExpiresAt.After(now) {
			continue
		}
		pub = append(pub, c.Public())
	}
	active, err := s.Repo.ListSessions(instanceID, []string{StatusActive}, 50)
	if err != nil {
		return StatusBundle{}, err
	}
	cutoff := now.Add(-24 * time.Hour)
	rows := make([]AccessRow, 0, 40)
	seenSess := map[string]bool{}
	for _, sess := range active {
		exp := sess.ExpiresAt
		rows = append(rows, AccessRow{
			ID: sess.ID, Kind: "session", Status: DisplayStatus("session", sess.Status), Username: sess.Username,
			SourceIP: sess.SourceIP, WriteLayer: sess.WriteLayer, At: sess.CreatedAt, ExpiresAt: &exp,
		})
		seenSess[sess.ID] = true
	}
	recent, _ := s.Repo.ListSessions(instanceID, nil, 30)
	shownSessions := append([]Session{}, active...)
	for _, sess := range recent {
		if seenSess[sess.ID] || sess.CreatedAt.Before(cutoff) {
			continue
		}
		exp := sess.ExpiresAt
		rows = append(rows, AccessRow{
			ID: sess.ID, Kind: "session", Status: DisplayStatus("session", sess.Status), Username: sess.Username,
			SourceIP: sess.SourceIP, WriteLayer: sess.WriteLayer, At: sess.CreatedAt, ExpiresAt: &exp,
		})
		shownSessions = append(shownSessions, sess)
		seenSess[sess.ID] = true
		if len(shownSessions) >= 20 {
			break
		}
	}
	failed := 0
	denied, _ := s.Repo.ListChallenges(instanceID, []string{StatusDenied, StatusExpired}, 50)
	for _, c := range denied {
		if c.CreatedAt.Before(cutoff) {
			continue
		}
		// Wrong OTP → Unauthorized; timeout without success → Expired.
		if c.Status == StatusDenied {
			failed += c.Attempts
		}
		if c.Attempts == 0 && c.Status == StatusExpired && c.OTPHash == "" && c.OTPGeneratedBy == "" {
			continue // never reached OTP stage
		}
		exp := c.ExpiresAt
		rows = append(rows, AccessRow{
			ID: c.ID, Kind: "challenge", Status: DisplayStatus("challenge", c.Status),
			Username: c.Username, SourceIP: c.SourceIP, AuthMethod: c.AuthMethod,
			Attempts: c.Attempts, At: c.CreatedAt, ExpiresAt: &exp, WriteLayer: "locked",
		})
	}
	sortAccessRows(rows)
	if len(rows) > 30 {
		rows = rows[:30]
	}
	write := "locked"
	if len(active) > 0 {
		write = "authorized"
	}
	prot := "disabled"
	if enabled {
		prot = "otp_required"
	}
	return StatusBundle{
		Enabled: enabled, Protection: prot, Pending: pub, ActiveSessions: shownSessions,
		AdministrativeAccess: rows,
		WriteLayerStatus: write, FailedAttempts: failed,
		OTPTTLSeconds: int(p.OTPTTL.Seconds()), SessionTTLSeconds: int(p.SessionTTL.Seconds()),
		IdleTTLSeconds: int(p.IdleTTL.Seconds()),
		HistoryRetentionDays: 30, HistoryPageSize: HistoryPageSize,
	}, nil
}

func sortAccessRows(rows []AccessRow) {
	for i := 0; i < len(rows); i++ {
		for j := i + 1; j < len(rows); j++ {
			if rows[j].At.After(rows[i].At) {
				rows[i], rows[j] = rows[j], rows[i]
			}
		}
	}
}

// ListHistory returns one page (default 20) of access events from the last 30 days.
func (s *Service) ListHistory(instanceID string, page, limit int) (HistoryPage, error) {
	now := time.Now().UTC()
	s.pruneHistory(now)
	if limit <= 0 || limit > 100 {
		limit = HistoryPageSize
	}
	if page < 1 {
		page = 1
	}
	since := now.Add(-HistoryRetention)
	offset := (page - 1) * limit
	events, total, err := s.Repo.ListEventsPage(instanceID, since, limit, offset)
	if err != nil {
		return HistoryPage{}, err
	}
	pages := 0
	if total > 0 {
		pages = (total + limit - 1) / limit
	}
	if page > pages && pages > 0 {
		page = pages
		offset = (page - 1) * limit
		events, total, err = s.Repo.ListEventsPage(instanceID, since, limit, offset)
		if err != nil {
			return HistoryPage{}, err
		}
	}
	if events == nil {
		events = []AccessEvent{}
	}
	return HistoryPage{
		Events: events, Total: total, Page: page, Pages: pages, Limit: limit,
		RetentionDays: 30, Since: since,
	}, nil
}

// RecordCommandAudit stores a ConnectX shell command audit event (from relay stream).
func (s *Service) RecordCommandAudit(accountID, instanceID, sessionID, result string, detail map[string]any) error {
	return s.audit(accountID, instanceID, "", sessionID, "connectx-relay", "connectx.command", result, "", detail)
}

func (s *Service) audit(accountID, instanceID, challengeID, sessionID, actor, action, result, sourceIP string, detail map[string]any) error {
	raw := ""
	if detail != nil {
		safe := redactAuditDetail(detail)
		b, _ := json.Marshal(safe)
		raw = string(b)
	}
	at := time.Now().UTC()
	s.auditMu.Lock()
	prev := s.lastHash
	sum := sha256.Sum256([]byte(strings.Join([]string{
		prev, at.Format(time.RFC3339Nano), accountID, instanceID, challengeID, sessionID, actor, action, result, sourceIP, raw,
	}, "|")))
	hash := hex.EncodeToString(sum[:])
	s.lastHash = hash
	s.auditMu.Unlock()
	return s.Repo.AddEvent(AccessEvent{
		At: at, AccountID: accountID, InstanceID: instanceID,
		ChallengeID: challengeID, SessionID: sessionID, Actor: actor, Action: action,
		Result: result, SourceIP: sourceIP, Detail: raw,
		PrevHash: prev, EventHash: hash,
	})
}

func redactAuditDetail(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "password") || strings.Contains(lk, "otp") || strings.Contains(lk, "token") || strings.Contains(lk, "secret") {
			out[k] = "[redacted]"
			continue
		}
		out[k] = v
	}
	return out
}

func normalizeUser(u string) string {
	u = strings.TrimSpace(u)
	if u == "" {
		return "root"
	}
	return u
}

// ErrString maps engine errors to stable API codes (no sensitive detail).
func ErrString(err error) string {
	switch err {
	case ErrNotFound:
		return "not_found"
	case ErrConflict:
		return "conflict"
	case ErrDenied:
		return "denied"
	case ErrExpired:
		return "expired"
	case ErrConsumed:
		return "consumed"
	case ErrInvalidOTP:
		return "Unauthorized"
	case ErrOTPNotReady:
		return "otp_not_ready"
	case ErrAttemptsExceed:
		return "Unauthorized"
	case ErrRateLimited:
		return "rate_limited"
	case ErrFailClosed:
		return "unavailable"
	default:
		if err == nil {
			return ""
		}
		return "error"
	}
}

func HTTPStatus(err error) int {
	switch err {
	case ErrNotFound:
		return 404
	case ErrConflict, ErrConsumed:
		return 409
	case ErrDenied:
		return 403
	case ErrExpired, ErrInvalidOTP, ErrOTPNotReady, ErrAttemptsExceed:
		return 401
	case ErrRateLimited:
		return 429
	case ErrFailClosed:
		return 503
	default:
		return 500
	}
}

func FormatError(err error) string {
	if err == nil {
		return ""
	}
	return fmt.Sprintf("%s", ErrString(err))
}
