//go:build postgres

package sshsecure

import (
	"database/sql"
	"strconv"
	"time"
)

// Postgres is a transactional repository backed by PostgreSQL.
type Postgres struct {
	db *sql.DB
}

func NewPostgres(db *sql.DB) *Postgres { return &Postgres{db: db} }

func (p *Postgres) EnsureSchema() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS cf_ssh_challenges (
			id TEXT PRIMARY KEY, account_id TEXT NOT NULL DEFAULT '', instance_id TEXT NOT NULL,
			worker_id TEXT NOT NULL DEFAULT '', username TEXT NOT NULL DEFAULT 'root',
			source_ip TEXT NOT NULL DEFAULT '', key_fingerprint TEXT NOT NULL DEFAULT '',
			auth_method TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending',
			attempts INT NOT NULL DEFAULT 0, max_attempts INT NOT NULL DEFAULT 3,
			otp_hash TEXT NOT NULL DEFAULT '', otp_expires_at TIMESTAMPTZ,
			otp_generated_by TEXT NOT NULL DEFAULT '', otp_generated_at TIMESTAMPTZ,
			session_id TEXT NOT NULL DEFAULT '', created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
			expires_at TIMESTAMPTZ NOT NULL, consumed_at TIMESTAMPTZ, updated_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
		`CREATE INDEX IF NOT EXISTS cf_ssh_challenges_instance_status ON cf_ssh_challenges(instance_id, status, created_at DESC)`,
		`CREATE TABLE IF NOT EXISTS cf_ssh_sessions (
			id TEXT PRIMARY KEY, account_id TEXT NOT NULL DEFAULT '', instance_id TEXT NOT NULL,
			worker_id TEXT NOT NULL DEFAULT '', challenge_id TEXT NOT NULL DEFAULT '',
			username TEXT NOT NULL DEFAULT 'root', source_ip TEXT NOT NULL DEFAULT '',
			key_fingerprint TEXT NOT NULL DEFAULT '', authorized_by TEXT NOT NULL DEFAULT '',
			write_layer TEXT NOT NULL DEFAULT 'authorized', status TEXT NOT NULL DEFAULT 'active',
			created_at TIMESTAMPTZ NOT NULL DEFAULT now(), last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
			expires_at TIMESTAMPTZ NOT NULL, idle_expires_at TIMESTAMPTZ NOT NULL,
			revoked_at TIMESTAMPTZ, revoke_reason TEXT NOT NULL DEFAULT '')`,
		`CREATE INDEX IF NOT EXISTS cf_ssh_sessions_instance_status ON cf_ssh_sessions(instance_id, status, created_at DESC)`,
		`CREATE TABLE IF NOT EXISTS cf_ssh_access_events (
			id BIGSERIAL PRIMARY KEY, at TIMESTAMPTZ NOT NULL DEFAULT now(),
			account_id TEXT NOT NULL DEFAULT '', instance_id TEXT NOT NULL DEFAULT '',
			challenge_id TEXT NOT NULL DEFAULT '', session_id TEXT NOT NULL DEFAULT '',
			actor TEXT NOT NULL DEFAULT '', action TEXT NOT NULL, result TEXT NOT NULL DEFAULT '',
			source_ip TEXT NOT NULL DEFAULT '', detail JSONB)`,
		`CREATE INDEX IF NOT EXISTS cf_ssh_access_events_instance_at ON cf_ssh_access_events(instance_id, at DESC)`,
		`ALTER TABLE cf_ssh_sessions ADD COLUMN IF NOT EXISTS access_minutes INT NOT NULL DEFAULT 0`,
		`ALTER TABLE cf_ssh_sessions ADD COLUMN IF NOT EXISTS relay_session_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE cf_ssh_access_events ADD COLUMN IF NOT EXISTS prev_hash TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE cf_ssh_access_events ADD COLUMN IF NOT EXISTS event_hash TEXT NOT NULL DEFAULT ''`,
	}
	for _, stmt := range stmts {
		if _, err := p.db.Exec(stmt); err != nil {
			return err
		}
	}
	return nil
}

func (p *Postgres) SaveChallenge(c Challenge) error {
	_, err := p.db.Exec(`INSERT INTO cf_ssh_challenges(
		id,account_id,instance_id,worker_id,username,source_ip,key_fingerprint,auth_method,status,
		attempts,max_attempts,otp_hash,otp_expires_at,otp_generated_by,otp_generated_at,session_id,
		created_at,expires_at,consumed_at,updated_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)
		ON CONFLICT (id) DO UPDATE SET
		status=EXCLUDED.status,attempts=EXCLUDED.attempts,otp_hash=EXCLUDED.otp_hash,
		otp_expires_at=EXCLUDED.otp_expires_at,otp_generated_by=EXCLUDED.otp_generated_by,
		otp_generated_at=EXCLUDED.otp_generated_at,session_id=EXCLUDED.session_id,
		consumed_at=EXCLUDED.consumed_at,updated_at=EXCLUDED.updated_at`,
		c.ID, c.AccountID, c.InstanceID, c.WorkerID, c.Username, c.SourceIP, c.KeyFingerprint, c.AuthMethod, c.Status,
		c.Attempts, c.MaxAttempts, c.OTPHash, c.OTPExpiresAt, c.OTPGeneratedBy, c.OTPGeneratedAt, c.SessionID,
		c.CreatedAt, c.ExpiresAt, c.ConsumedAt, c.UpdatedAt)
	return err
}

func scanChallenge(s interface{ Scan(...any) error }) (Challenge, error) {
	var c Challenge
	var otpExp, otpGen, consumed sql.NullTime
	err := s.Scan(&c.ID, &c.AccountID, &c.InstanceID, &c.WorkerID, &c.Username, &c.SourceIP, &c.KeyFingerprint,
		&c.AuthMethod, &c.Status, &c.Attempts, &c.MaxAttempts, &c.OTPHash, &otpExp, &c.OTPGeneratedBy, &otpGen,
		&c.SessionID, &c.CreatedAt, &c.ExpiresAt, &consumed, &c.UpdatedAt)
	if err != nil {
		return c, err
	}
	if otpExp.Valid {
		t := otpExp.Time.UTC()
		c.OTPExpiresAt = &t
	}
	if otpGen.Valid {
		t := otpGen.Time.UTC()
		c.OTPGeneratedAt = &t
	}
	if consumed.Valid {
		t := consumed.Time.UTC()
		c.ConsumedAt = &t
	}
	return c, nil
}

func (p *Postgres) GetChallenge(id string) (Challenge, error) {
	row := p.db.QueryRow(`SELECT id,account_id,instance_id,worker_id,username,source_ip,key_fingerprint,auth_method,status,
		attempts,max_attempts,otp_hash,otp_expires_at,otp_generated_by,otp_generated_at,session_id,
		created_at,expires_at,consumed_at,updated_at FROM cf_ssh_challenges WHERE id=$1`, id)
	c, err := scanChallenge(row)
	if err == sql.ErrNoRows {
		return Challenge{}, ErrNotFound
	}
	return c, err
}

func (p *Postgres) ListChallenges(instanceID string, statuses []string, limit int) ([]Challenge, error) {
	if limit <= 0 {
		limit = 50
	}
	if statuses == nil {
		statuses = []string{}
	}
	rows, err := p.db.Query(`SELECT id,account_id,instance_id,worker_id,username,source_ip,key_fingerprint,auth_method,status,
		attempts,max_attempts,otp_hash,otp_expires_at,otp_generated_by,otp_generated_at,session_id,
		created_at,expires_at,consumed_at,updated_at FROM cf_ssh_challenges
		WHERE instance_id=$1 AND (cardinality($2::text[])=0 OR status = ANY($2))
		ORDER BY created_at DESC LIMIT $3`, instanceID, statuses, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Challenge{}
	for rows.Next() {
		c, err := scanChallenge(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (p *Postgres) AttachOTP(challengeID, otpHash, generatedBy string, otpExpires, now time.Time) (Challenge, error) {
	res, err := p.db.Exec(`UPDATE cf_ssh_challenges SET otp_hash=$2, otp_generated_by=$3, otp_generated_at=$4,
		otp_expires_at=$5, status='otp_ready', attempts=0, updated_at=$4
		WHERE id=$1 AND expires_at>$4 AND status IN ('pending','otp_ready')`,
		challengeID, otpHash, generatedBy, now, otpExpires)
	if err != nil {
		return Challenge{}, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		c, e := p.GetChallenge(challengeID)
		if e != nil {
			return Challenge{}, e
		}
		if c.ExpiresAt.Before(now) {
			return Challenge{}, ErrExpired
		}
		return Challenge{}, ErrConflict
	}
	return p.GetChallenge(challengeID)
}

func (p *Postgres) ConsumeOTP(challengeID, otpHash string, now time.Time) (Challenge, error) {
	tx, err := p.db.Begin()
	if err != nil {
		return Challenge{}, err
	}
	defer tx.Rollback()
	row := tx.QueryRow(`SELECT id,account_id,instance_id,worker_id,username,source_ip,key_fingerprint,auth_method,status,
		attempts,max_attempts,otp_hash,otp_expires_at,otp_generated_by,otp_generated_at,session_id,
		created_at,expires_at,consumed_at,updated_at FROM cf_ssh_challenges WHERE id=$1 FOR UPDATE`, challengeID)
	c, err := scanChallenge(row)
	if err == sql.ErrNoRows {
		return Challenge{}, ErrNotFound
	}
	if err != nil {
		return Challenge{}, err
	}
	if c.Status == StatusConsumed {
		return Challenge{}, ErrConsumed
	}
	if c.ExpiresAt.Before(now) || c.Status == StatusExpired || c.Status == StatusDenied {
		return Challenge{}, ErrExpired
	}
	if c.Status != StatusOTPReady || c.OTPHash == "" || c.OTPExpiresAt == nil || c.OTPExpiresAt.Before(now) || c.OTPHash != otpHash {
		return Challenge{}, ErrInvalidOTP
	}
	res, err := tx.Exec(`UPDATE cf_ssh_challenges SET status='consumed', otp_hash='', consumed_at=$2, updated_at=$2
		WHERE id=$1 AND status='otp_ready' AND otp_hash=$3 AND otp_expires_at>$2 AND expires_at>$2`,
		challengeID, now, otpHash)
	if err != nil {
		return Challenge{}, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return Challenge{}, ErrConsumed
	}
	if err := tx.Commit(); err != nil {
		return Challenge{}, err
	}
	c.Status = StatusConsumed
	c.OTPHash = ""
	t := now
	c.ConsumedAt = &t
	c.UpdatedAt = now
	return c, nil
}

func (p *Postgres) RegisterOTPAttempt(challengeID string, now time.Time) (Challenge, error) {
	_, err := p.db.Exec(`UPDATE cf_ssh_challenges SET attempts=attempts+1, updated_at=$2,
		status=CASE WHEN attempts+1 >= max_attempts THEN 'denied' ELSE status END
		WHERE id=$1`, challengeID, now)
	if err != nil {
		return Challenge{}, err
	}
	return p.GetChallenge(challengeID)
}

func (p *Postgres) ExpireStale(now time.Time) error {
	_, err := p.db.Exec(`UPDATE cf_ssh_challenges SET status='expired', otp_hash='', updated_at=$1
		WHERE status IN ('pending','otp_ready') AND expires_at<=$1`, now)
	if err != nil {
		return err
	}
	// OTP TTL elapsed (challenge window may still be open) → Expired in Administrative sessions.
	_, err = p.db.Exec(`UPDATE cf_ssh_challenges SET status='expired', otp_hash='', updated_at=$1
		WHERE status='otp_ready' AND otp_expires_at IS NOT NULL AND otp_expires_at<=$1`, now)
	if err != nil {
		return err
	}
	_, err = p.db.Exec(`UPDATE cf_ssh_sessions SET status='expired', revoked_at=$1, revoke_reason='expired'
		WHERE status='active' AND expires_at<=$1`, now)
	if err != nil {
		return err
	}
	_, err = p.db.Exec(`UPDATE cf_ssh_sessions SET status='idle_ended', revoked_at=$1, revoke_reason='idle_timeout'
		WHERE status='active' AND idle_expires_at<=$1`, now)
	return err
}

func (p *Postgres) SaveSession(s Session) error {
	_, err := p.db.Exec(`INSERT INTO cf_ssh_sessions(
		id,account_id,instance_id,worker_id,challenge_id,username,source_ip,key_fingerprint,authorized_by,
		write_layer,status,created_at,last_seen_at,expires_at,idle_expires_at,revoked_at,revoke_reason,
		access_minutes,relay_session_id)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)
		ON CONFLICT (id) DO UPDATE SET status=EXCLUDED.status,last_seen_at=EXCLUDED.last_seen_at,
		expires_at=EXCLUDED.expires_at,idle_expires_at=EXCLUDED.idle_expires_at,
		revoked_at=EXCLUDED.revoked_at,revoke_reason=EXCLUDED.revoke_reason,
		access_minutes=EXCLUDED.access_minutes,relay_session_id=EXCLUDED.relay_session_id`,
		s.ID, s.AccountID, s.InstanceID, s.WorkerID, s.ChallengeID, s.Username, s.SourceIP, s.KeyFingerprint, s.AuthorizedBy,
		s.WriteLayer, s.Status, s.CreatedAt, s.LastSeenAt, s.ExpiresAt, s.IdleExpiresAt, s.RevokedAt, s.RevokeReason,
		s.AccessMinutes, s.RelaySessionID)
	return err
}

func scanSession(s interface{ Scan(...any) error }) (Session, error) {
	var sess Session
	var revoked sql.NullTime
	err := s.Scan(&sess.ID, &sess.AccountID, &sess.InstanceID, &sess.WorkerID, &sess.ChallengeID, &sess.Username,
		&sess.SourceIP, &sess.KeyFingerprint, &sess.AuthorizedBy, &sess.WriteLayer, &sess.Status,
		&sess.CreatedAt, &sess.LastSeenAt, &sess.ExpiresAt, &sess.IdleExpiresAt, &revoked, &sess.RevokeReason,
		&sess.AccessMinutes, &sess.RelaySessionID)
	if err != nil {
		return sess, err
	}
	if revoked.Valid {
		t := revoked.Time.UTC()
		sess.RevokedAt = &t
	}
	return sess, nil
}

func (p *Postgres) GetSession(id string) (Session, error) {
	row := p.db.QueryRow(`SELECT id,account_id,instance_id,worker_id,challenge_id,username,source_ip,key_fingerprint,
		authorized_by,write_layer,status,created_at,last_seen_at,expires_at,idle_expires_at,revoked_at,revoke_reason,
		COALESCE(access_minutes,0),COALESCE(relay_session_id,'')
		FROM cf_ssh_sessions WHERE id=$1`, id)
	s, err := scanSession(row)
	if err == sql.ErrNoRows {
		return Session{}, ErrNotFound
	}
	return s, err
}

func (p *Postgres) ListSessions(instanceID string, statuses []string, limit int) ([]Session, error) {
	if limit <= 0 {
		limit = 50
	}
	if statuses == nil {
		statuses = []string{}
	}
	rows, err := p.db.Query(`SELECT id,account_id,instance_id,worker_id,challenge_id,username,source_ip,key_fingerprint,
		authorized_by,write_layer,status,created_at,last_seen_at,expires_at,idle_expires_at,revoked_at,revoke_reason,
		COALESCE(access_minutes,0),COALESCE(relay_session_id,'')
		FROM cf_ssh_sessions WHERE instance_id=$1 AND (cardinality($2::text[])=0 OR status = ANY($2))
		ORDER BY created_at DESC LIMIT $3`, instanceID, statuses, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Session{}
	for rows.Next() {
		s, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (p *Postgres) RevokeSession(id, reason string, now time.Time) (Session, error) {
	res, err := p.db.Exec(`UPDATE cf_ssh_sessions SET status='revoked', revoked_at=$2, revoke_reason=$3
		WHERE id=$1 AND status='active'`, id, now, reason)
	if err != nil {
		return Session{}, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		s, e := p.GetSession(id)
		if e != nil {
			return Session{}, e
		}
		return s, ErrConflict
	}
	return p.GetSession(id)
}

func (p *Postgres) TouchSession(id string, lastSeen, idleExpires time.Time) error {
	res, err := p.db.Exec(`UPDATE cf_ssh_sessions SET last_seen_at=$2, idle_expires_at=$3 WHERE id=$1 AND status='active'`,
		id, lastSeen, idleExpires)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrConflict
	}
	return nil
}

func (p *Postgres) AddEvent(e AccessEvent) error {
	var detail any
	if e.Detail != "" {
		detail = e.Detail
	}
	_, err := p.db.Exec(`INSERT INTO cf_ssh_access_events(at,account_id,instance_id,challenge_id,session_id,actor,action,result,source_ip,detail,prev_hash,event_hash)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		e.At, e.AccountID, e.InstanceID, e.ChallengeID, e.SessionID, e.Actor, e.Action, e.Result, e.SourceIP, detail, e.PrevHash, e.EventHash)
	return err
}

func (p *Postgres) ListEvents(instanceID string, limit int) ([]AccessEvent, error) {
	events, _, err := p.ListEventsPage(instanceID, time.Time{}, limit, 0)
	return events, err
}

func (p *Postgres) ListEventsPage(instanceID string, since time.Time, limit, offset int) ([]AccessEvent, int, error) {
	if limit <= 0 {
		limit = 20
	}
	if offset < 0 {
		offset = 0
	}
	args := []any{instanceID}
	where := `WHERE instance_id=$1`
	if !since.IsZero() {
		args = append(args, since.UTC())
		where += ` AND at>=$2`
	}
	var total int
	countQ := `SELECT COUNT(*) FROM cf_ssh_access_events ` + where
	if err := p.db.QueryRow(countQ, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	limIdx := len(args) + 1
	offIdx := len(args) + 2
	args = append(args, limit, offset)
	rows, err := p.db.Query(`SELECT id,at,account_id,instance_id,challenge_id,session_id,actor,action,result,source_ip,COALESCE(detail::text,'')
		FROM cf_ssh_access_events `+where+` ORDER BY at DESC LIMIT $`+strconv.Itoa(limIdx)+` OFFSET $`+strconv.Itoa(offIdx), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []AccessEvent{}
	for rows.Next() {
		var e AccessEvent
		if err := rows.Scan(&e.ID, &e.At, &e.AccountID, &e.InstanceID, &e.ChallengeID, &e.SessionID, &e.Actor, &e.Action, &e.Result, &e.SourceIP, &e.Detail); err != nil {
			return nil, 0, err
		}
		out = append(out, e)
	}
	return out, total, rows.Err()
}

func (p *Postgres) DeleteEventsBefore(before time.Time) (int64, error) {
	res, err := p.db.Exec(`DELETE FROM cf_ssh_access_events WHERE at < $1`, before.UTC())
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}
