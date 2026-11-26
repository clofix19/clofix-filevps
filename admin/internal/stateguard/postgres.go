//go:build postgres

package stateguard

import (
	"database/sql"
	"encoding/json"
	"time"
)

// Postgres is a PostgreSQL-backed StateGuard repository.
type Postgres struct {
	db *sql.DB
}

func NewPostgres(db *sql.DB) *Postgres { return &Postgres{db: db} }

func (p *Postgres) EnsureSchema() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS cf_stateguard_settings (
			instance_id TEXT PRIMARY KEY, account_id TEXT NOT NULL DEFAULT '',
			enabled BOOLEAN NOT NULL DEFAULT false, mode TEXT NOT NULL DEFAULT 'disabled',
			lifecycle TEXT NOT NULL DEFAULT 'UNINITIALIZED', interval_seconds INT NOT NULL DEFAULT 3600,
			storage_bytes BIGINT NOT NULL DEFAULT 0, current_commit_id TEXT NOT NULL DEFAULT '',
			current_generation BIGINT NOT NULL DEFAULT 0, last_capture_at TIMESTAMPTZ,
			last_verify_at TIMESTAMPTZ, last_push_at TIMESTAMPTZ, next_verify_at TIMESTAMPTZ,
			worker_id TEXT NOT NULL DEFAULT '', error_message TEXT NOT NULL DEFAULT '',
			pending_diff JSONB NOT NULL DEFAULT '{"instance_id":"","changes":[]}',
			created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
		`CREATE TABLE IF NOT EXISTS cf_stateguard_repositories (
			id TEXT PRIMARY KEY, instance_id TEXT NOT NULL UNIQUE, account_id TEXT NOT NULL DEFAULT '',
			worker_id TEXT NOT NULL DEFAULT '', local_path TEXT NOT NULL DEFAULT '',
			remote_ref TEXT NOT NULL DEFAULT 'refs/heads/main', head_commit_id TEXT NOT NULL DEFAULT '',
			initialized_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
		`CREATE TABLE IF NOT EXISTS cf_stateguard_commits (
			id TEXT PRIMARY KEY, instance_id TEXT NOT NULL, account_id TEXT NOT NULL DEFAULT '',
			parent_id TEXT NOT NULL DEFAULT '', message TEXT NOT NULL DEFAULT '', author TEXT NOT NULL DEFAULT '',
			session_id TEXT NOT NULL DEFAULT '', manifest_hash TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'local', generation BIGINT NOT NULL DEFAULT 0,
			signature_kid TEXT NOT NULL DEFAULT '', signed_at TIMESTAMPTZ,
			created_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
		`CREATE TABLE IF NOT EXISTS cf_stateguard_audit_logs (
			id BIGSERIAL PRIMARY KEY, at TIMESTAMPTZ NOT NULL DEFAULT now(),
			account_id TEXT NOT NULL DEFAULT '', instance_id TEXT NOT NULL DEFAULT '',
			actor TEXT NOT NULL DEFAULT '', action TEXT NOT NULL, result TEXT NOT NULL DEFAULT '',
			worker_id TEXT NOT NULL DEFAULT '', detail JSONB)`,
		`CREATE TABLE IF NOT EXISTS cf_stateguard_artifacts (
			id TEXT PRIMARY KEY, instance_id TEXT NOT NULL, account_id TEXT NOT NULL DEFAULT '',
			commit_id TEXT NOT NULL DEFAULT '', content_hash TEXT NOT NULL, size_bytes BIGINT NOT NULL DEFAULT 0,
			content_type TEXT NOT NULL DEFAULT '', storage_key TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
		`ALTER TABLE cf_stateguard_commits ADD COLUMN IF NOT EXISTS snapshot JSONB NOT NULL DEFAULT '[]'`,
		`DROP INDEX IF EXISTS cf_stateguard_artifacts_hash`,
		`CREATE INDEX IF NOT EXISTS cf_stateguard_artifacts_hash ON cf_stateguard_artifacts(account_id, content_hash)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS cf_stateguard_artifacts_commit ON cf_stateguard_artifacts(commit_id)`,
		`CREATE TABLE IF NOT EXISTS cf_stateguard_deployments (
			id TEXT PRIMARY KEY, instance_id TEXT NOT NULL, account_id TEXT NOT NULL DEFAULT '',
			commit_id TEXT NOT NULL, generation BIGINT NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'pending',
			activated_at TIMESTAMPTZ, rolled_back_at TIMESTAMPTZ, error_message TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
		`CREATE TABLE IF NOT EXISTS cf_stateguard_verifications (
			id BIGSERIAL PRIMARY KEY, instance_id TEXT NOT NULL, account_id TEXT NOT NULL DEFAULT '',
			commit_id TEXT NOT NULL DEFAULT '', result TEXT NOT NULL DEFAULT '', drift_count INT NOT NULL DEFAULT 0,
			detail JSONB, created_at TIMESTAMPTZ NOT NULL DEFAULT now())`,
		`CREATE TABLE IF NOT EXISTS cf_stateguard_signing_keys (
			id TEXT PRIMARY KEY, account_id TEXT NOT NULL DEFAULT '', algorithm TEXT NOT NULL DEFAULT 'ed25519',
			public_key TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active',
			created_at TIMESTAMPTZ NOT NULL DEFAULT now(), revoked_at TIMESTAMPTZ)`,
		`CREATE INDEX IF NOT EXISTS cf_stateguard_commits_instance ON cf_stateguard_commits(instance_id, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS cf_stateguard_audit_instance_at ON cf_stateguard_audit_logs(instance_id, at DESC)`,
		`CREATE INDEX IF NOT EXISTS cf_stateguard_settings_next_verify ON cf_stateguard_settings(enabled, next_verify_at)`,
	}
	for _, stmt := range stmts {
		if _, err := p.db.Exec(stmt); err != nil {
			return err
		}
	}
	return nil
}

func (p *Postgres) GetSettings(instanceID string) (Settings, error) {
	var s Settings
	var lastCap, lastVer, lastPush, nextVer sql.NullTime
	var pending []byte
	err := p.db.QueryRow(`SELECT instance_id,account_id,enabled,mode,lifecycle,interval_seconds,storage_bytes,
		current_commit_id,current_generation,last_capture_at,last_verify_at,last_push_at,next_verify_at,
		worker_id,error_message,pending_diff,created_at,updated_at
		FROM cf_stateguard_settings WHERE instance_id=$1`, instanceID).Scan(
		&s.InstanceID, &s.AccountID, &s.Enabled, &s.Mode, &s.Lifecycle, &s.IntervalSeconds, &s.StorageBytes,
		&s.CurrentCommitID, &s.CurrentGeneration, &lastCap, &lastVer, &lastPush, &nextVer,
		&s.WorkerID, &s.ErrorMessage, &pending, &s.CreatedAt, &s.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return Settings{}, ErrNotFound
	}
	if err != nil {
		return Settings{}, err
	}
	if lastCap.Valid {
		t := lastCap.Time.UTC()
		s.LastCaptureAt = &t
	}
	if lastVer.Valid {
		t := lastVer.Time.UTC()
		s.LastVerifyAt = &t
	}
	if lastPush.Valid {
		t := lastPush.Time.UTC()
		s.LastPushAt = &t
	}
	if nextVer.Valid {
		t := nextVer.Time.UTC()
		s.NextVerifyAt = &t
	}
	_ = pending
	return s, nil
}

func (p *Postgres) SaveSettings(s Settings) error {
	_, err := p.db.Exec(`INSERT INTO cf_stateguard_settings(
		instance_id,account_id,enabled,mode,lifecycle,interval_seconds,storage_bytes,
		current_commit_id,current_generation,last_capture_at,last_verify_at,last_push_at,next_verify_at,
		worker_id,error_message,created_at,updated_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
		ON CONFLICT (instance_id) DO UPDATE SET
		account_id=EXCLUDED.account_id,enabled=EXCLUDED.enabled,mode=EXCLUDED.mode,
		lifecycle=EXCLUDED.lifecycle,interval_seconds=EXCLUDED.interval_seconds,
		storage_bytes=EXCLUDED.storage_bytes,current_commit_id=EXCLUDED.current_commit_id,
		current_generation=EXCLUDED.current_generation,last_capture_at=EXCLUDED.last_capture_at,
		last_verify_at=EXCLUDED.last_verify_at,last_push_at=EXCLUDED.last_push_at,
		next_verify_at=EXCLUDED.next_verify_at,worker_id=EXCLUDED.worker_id,
		error_message=EXCLUDED.error_message,updated_at=EXCLUDED.updated_at`,
		s.InstanceID, s.AccountID, s.Enabled, s.Mode, s.Lifecycle, s.IntervalSeconds, s.StorageBytes,
		s.CurrentCommitID, s.CurrentGeneration, s.LastCaptureAt, s.LastVerifyAt, s.LastPushAt, s.NextVerifyAt,
		s.WorkerID, s.ErrorMessage, s.CreatedAt, s.UpdatedAt)
	return err
}

func (p *Postgres) GetRepository(instanceID string) (RepositoryMeta, error) {
	var r RepositoryMeta
	err := p.db.QueryRow(`SELECT id,instance_id,account_id,worker_id,local_path,remote_ref,head_commit_id,initialized_at,updated_at
		FROM cf_stateguard_repositories WHERE instance_id=$1`, instanceID).Scan(
		&r.ID, &r.InstanceID, &r.AccountID, &r.WorkerID, &r.LocalPath, &r.RemoteRef, &r.HeadCommitID, &r.InitializedAt, &r.UpdatedAt)
	if err == sql.ErrNoRows {
		return RepositoryMeta{}, ErrNotFound
	}
	return r, err
}

func (p *Postgres) SaveRepository(r RepositoryMeta) error {
	_, err := p.db.Exec(`INSERT INTO cf_stateguard_repositories(
		id,instance_id,account_id,worker_id,local_path,remote_ref,head_commit_id,initialized_at,updated_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (instance_id) DO UPDATE SET
		id=EXCLUDED.id,account_id=EXCLUDED.account_id,worker_id=EXCLUDED.worker_id,
		local_path=EXCLUDED.local_path,remote_ref=EXCLUDED.remote_ref,
		head_commit_id=EXCLUDED.head_commit_id,updated_at=EXCLUDED.updated_at`,
		r.ID, r.InstanceID, r.AccountID, r.WorkerID, r.LocalPath, r.RemoteRef, r.HeadCommitID, r.InitializedAt, r.UpdatedAt)
	return err
}

func encodeSnapshot(changes []FileChange) []byte {
	if changes == nil {
		changes = []FileChange{}
	}
	b, _ := json.Marshal(changes)
	return b
}

func decodeSnapshot(b []byte, c *Commit) {
	if len(b) == 0 || string(b) == "null" {
		c.Changes = []FileChange{}
		return
	}
	_ = json.Unmarshal(b, &c.Changes)
	if c.Changes == nil {
		c.Changes = []FileChange{}
	}
}

func (p *Postgres) AddCommit(c Commit) error {
	_, err := p.db.Exec(`INSERT INTO cf_stateguard_commits(
		id,instance_id,account_id,parent_id,message,author,session_id,manifest_hash,status,generation,signature_kid,signed_at,created_at,snapshot)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		c.ID, c.InstanceID, c.AccountID, c.ParentID, c.Message, c.Author, c.SessionID, c.ManifestHash,
		c.Status, c.Generation, c.SignatureKID, c.SignedAt, c.CreatedAt, encodeSnapshot(c.Changes))
	return err
}

func (p *Postgres) ListCommits(instanceID string, limit int) ([]Commit, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := p.db.Query(`SELECT id,instance_id,account_id,parent_id,message,author,session_id,manifest_hash,status,generation,signature_kid,signed_at,created_at,COALESCE(snapshot,'[]')
		FROM cf_stateguard_commits WHERE instance_id=$1 ORDER BY created_at DESC LIMIT $2`, instanceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Commit, 0)
	for rows.Next() {
		var c Commit
		var signed sql.NullTime
		var snap []byte
		if err := rows.Scan(&c.ID, &c.InstanceID, &c.AccountID, &c.ParentID, &c.Message, &c.Author, &c.SessionID,
			&c.ManifestHash, &c.Status, &c.Generation, &c.SignatureKID, &signed, &c.CreatedAt, &snap); err != nil {
			return nil, err
		}
		if signed.Valid {
			t := signed.Time.UTC()
			c.SignedAt = &t
		}
		decodeSnapshot(snap, &c)
		out = append(out, c)
	}
	return out, rows.Err()
}

func (p *Postgres) GetCommit(id string) (Commit, error) {
	var c Commit
	var signed sql.NullTime
	var snap []byte
	err := p.db.QueryRow(`SELECT id,instance_id,account_id,parent_id,message,author,session_id,manifest_hash,status,generation,signature_kid,signed_at,created_at,COALESCE(snapshot,'[]')
		FROM cf_stateguard_commits WHERE id=$1`, id).Scan(
		&c.ID, &c.InstanceID, &c.AccountID, &c.ParentID, &c.Message, &c.Author, &c.SessionID,
		&c.ManifestHash, &c.Status, &c.Generation, &c.SignatureKID, &signed, &c.CreatedAt, &snap)
	if err == sql.ErrNoRows {
		return Commit{}, ErrNotFound
	}
	if signed.Valid {
		t := signed.Time.UTC()
		c.SignedAt = &t
	}
	decodeSnapshot(snap, &c)
	return c, err
}

func (p *Postgres) SavePendingDiff(instanceID string, d DiffResult) error {
	d.InstanceID = instanceID
	b, err := json.Marshal(d)
	if err != nil {
		return err
	}
	res, err := p.db.Exec(`UPDATE cf_stateguard_settings SET pending_diff=$2, updated_at=$3 WHERE instance_id=$1`,
		instanceID, b, time.Now().UTC())
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *Postgres) GetPendingDiff(instanceID string) (DiffResult, error) {
	var b []byte
	err := p.db.QueryRow(`SELECT pending_diff FROM cf_stateguard_settings WHERE instance_id=$1`, instanceID).Scan(&b)
	if err == sql.ErrNoRows {
		return DiffResult{InstanceID: instanceID, Changes: []FileChange{}}, nil
	}
	if err != nil {
		return DiffResult{}, err
	}
	var d DiffResult
	if len(b) == 0 {
		return DiffResult{InstanceID: instanceID, Changes: []FileChange{}}, nil
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return DiffResult{InstanceID: instanceID, Changes: []FileChange{}}, nil
	}
	if d.Changes == nil {
		d.Changes = []FileChange{}
	}
	d.InstanceID = instanceID
	return d, nil
}

func (p *Postgres) AddAudit(e AuditEvent) error {
	if e.At.IsZero() {
		e.At = time.Now().UTC()
	}
	var detail any
	if e.Detail != "" {
		detail = json.RawMessage(e.Detail)
		if !json.Valid([]byte(e.Detail)) {
			b, _ := json.Marshal(map[string]string{"text": e.Detail})
			detail = json.RawMessage(b)
		}
	}
	_, err := p.db.Exec(`INSERT INTO cf_stateguard_audit_logs(at,account_id,instance_id,actor,action,result,worker_id,detail)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, e.At, e.AccountID, e.InstanceID, e.Actor, e.Action, e.Result, e.WorkerID, detail)
	return err
}

func (p *Postgres) ListAudit(instanceID string, limit int) ([]AuditEvent, error) {
	if limit <= 0 {
		limit = AuditPageSize
	}
	since := time.Now().UTC().Add(-AuditRetention)
	events, _, err := p.ListAuditPage(instanceID, since, 1, limit)
	return events, err
}

func (p *Postgres) ListAuditPage(instanceID string, since time.Time, page, limit int) ([]AuditEvent, int, error) {
	if limit <= 0 {
		limit = AuditPageSize
	}
	if page < 1 {
		page = 1
	}
	var total int
	if err := p.db.QueryRow(`SELECT COUNT(*) FROM cf_stateguard_audit_logs WHERE instance_id=$1 AND at >= $2`,
		instanceID, since).Scan(&total); err != nil {
		return nil, 0, err
	}
	offset := (page - 1) * limit
	rows, err := p.db.Query(`SELECT id,at,account_id,instance_id,actor,action,result,worker_id,COALESCE(detail::text,'')
		FROM cf_stateguard_audit_logs WHERE instance_id=$1 AND at >= $2
		ORDER BY at DESC LIMIT $3 OFFSET $4`, instanceID, since, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]AuditEvent, 0, limit)
	for rows.Next() {
		var e AuditEvent
		if err := rows.Scan(&e.ID, &e.At, &e.AccountID, &e.InstanceID, &e.Actor, &e.Action, &e.Result, &e.WorkerID, &e.Detail); err != nil {
			return nil, 0, err
		}
		out = append(out, e)
	}
	return out, total, rows.Err()
}

func (p *Postgres) DeleteAuditBefore(before time.Time) (int64, error) {
	res, err := p.db.Exec(`DELETE FROM cf_stateguard_audit_logs WHERE at < $1`, before)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (p *Postgres) SetStorageBytes(instanceID string, bytes int64, now time.Time) error {
	res, err := p.db.Exec(`UPDATE cf_stateguard_settings SET storage_bytes=$2, updated_at=$3 WHERE instance_id=$1`,
		instanceID, bytes, now)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *Postgres) ListEnabledDue(now time.Time, limit int) ([]Settings, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := p.db.Query(`SELECT instance_id,account_id,enabled,mode,lifecycle,interval_seconds,storage_bytes,
		current_commit_id,current_generation,last_capture_at,last_verify_at,last_push_at,next_verify_at,
		worker_id,error_message,created_at,updated_at
		FROM cf_stateguard_settings WHERE enabled=true AND (next_verify_at IS NULL OR next_verify_at<=$1)
		ORDER BY next_verify_at NULLS FIRST LIMIT $2`, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Settings, 0)
	for rows.Next() {
		var s Settings
		var lastCap, lastVer, lastPush, nextVer sql.NullTime
		if err := rows.Scan(&s.InstanceID, &s.AccountID, &s.Enabled, &s.Mode, &s.Lifecycle, &s.IntervalSeconds, &s.StorageBytes,
			&s.CurrentCommitID, &s.CurrentGeneration, &lastCap, &lastVer, &lastPush, &nextVer,
			&s.WorkerID, &s.ErrorMessage, &s.CreatedAt, &s.UpdatedAt); err != nil {
			return nil, err
		}
		if lastCap.Valid {
			t := lastCap.Time.UTC()
			s.LastCaptureAt = &t
		}
		if lastVer.Valid {
			t := lastVer.Time.UTC()
			s.LastVerifyAt = &t
		}
		if lastPush.Valid {
			t := lastPush.Time.UTC()
			s.LastPushAt = &t
		}
		if nextVer.Valid {
			t := nextVer.Time.UTC()
			s.NextVerifyAt = &t
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (p *Postgres) SaveCommit(c Commit) error {
	_, err := p.db.Exec(`INSERT INTO cf_stateguard_commits(
		id,instance_id,account_id,parent_id,message,author,session_id,manifest_hash,status,generation,signature_kid,signed_at,created_at,snapshot)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
		ON CONFLICT (id) DO UPDATE SET
		status=EXCLUDED.status,signature_kid=EXCLUDED.signature_kid,signed_at=EXCLUDED.signed_at,
		generation=EXCLUDED.generation,manifest_hash=EXCLUDED.manifest_hash,message=EXCLUDED.message,
		snapshot=CASE WHEN EXCLUDED.snapshot IS NOT NULL AND EXCLUDED.snapshot::text <> '[]' THEN EXCLUDED.snapshot ELSE cf_stateguard_commits.snapshot END`,
		c.ID, c.InstanceID, c.AccountID, c.ParentID, c.Message, c.Author, c.SessionID, c.ManifestHash,
		c.Status, c.Generation, c.SignatureKID, c.SignedAt, c.CreatedAt, encodeSnapshot(c.Changes))
	return err
}

func (p *Postgres) AddArtifact(a Artifact) error {
	_, err := p.db.Exec(`INSERT INTO cf_stateguard_artifacts(
		id,instance_id,account_id,commit_id,content_hash,size_bytes,content_type,storage_key,created_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (commit_id) DO UPDATE SET
		content_hash=EXCLUDED.content_hash,size_bytes=EXCLUDED.size_bytes,storage_key=EXCLUDED.storage_key,
		content_type=EXCLUDED.content_type`,
		a.ID, a.InstanceID, a.AccountID, a.CommitID, a.ContentHash, a.SizeBytes, a.ContentType, a.StorageKey, a.CreatedAt)
	return err
}

func (p *Postgres) GetArtifactByHash(accountID, contentHash string) (Artifact, error) {
	var a Artifact
	err := p.db.QueryRow(`SELECT id,instance_id,account_id,commit_id,content_hash,size_bytes,content_type,storage_key,created_at
		FROM cf_stateguard_artifacts WHERE account_id=$1 AND content_hash=$2 ORDER BY created_at DESC LIMIT 1`, accountID, contentHash).Scan(
		&a.ID, &a.InstanceID, &a.AccountID, &a.CommitID, &a.ContentHash, &a.SizeBytes, &a.ContentType, &a.StorageKey, &a.CreatedAt)
	if err == sql.ErrNoRows {
		return Artifact{}, ErrNotFound
	}
	return a, err
}

func (p *Postgres) GetArtifactByCommit(commitID string) (Artifact, error) {
	var a Artifact
	err := p.db.QueryRow(`SELECT id,instance_id,account_id,commit_id,content_hash,size_bytes,content_type,storage_key,created_at
		FROM cf_stateguard_artifacts WHERE commit_id=$1`, commitID).Scan(
		&a.ID, &a.InstanceID, &a.AccountID, &a.CommitID, &a.ContentHash, &a.SizeBytes, &a.ContentType, &a.StorageKey, &a.CreatedAt)
	if err == sql.ErrNoRows {
		return Artifact{}, ErrNotFound
	}
	return a, err
}

func (p *Postgres) ListArtifacts(instanceID string, limit int) ([]Artifact, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := p.db.Query(`SELECT id,instance_id,account_id,commit_id,content_hash,size_bytes,content_type,storage_key,created_at
		FROM cf_stateguard_artifacts WHERE instance_id=$1 ORDER BY created_at DESC LIMIT $2`, instanceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Artifact, 0)
	for rows.Next() {
		var a Artifact
		if err := rows.Scan(&a.ID, &a.InstanceID, &a.AccountID, &a.CommitID, &a.ContentHash, &a.SizeBytes, &a.ContentType, &a.StorageKey, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (p *Postgres) SumArtifactBytes(accountID string) (int64, error) {
	var sum sql.NullInt64
	err := p.db.QueryRow(`SELECT COALESCE(SUM(size_bytes),0) FROM (
		SELECT DISTINCT ON (content_hash) size_bytes FROM cf_stateguard_artifacts WHERE account_id=$1
	) t`, accountID).Scan(&sum)
	if err != nil {
		return 0, err
	}
	if sum.Valid {
		return sum.Int64, nil
	}
	return 0, nil
}

func (p *Postgres) AddDeployment(d Deployment) error {
	_, err := p.db.Exec(`INSERT INTO cf_stateguard_deployments(
		id,instance_id,account_id,commit_id,generation,status,activated_at,rolled_back_at,error_message,created_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		d.ID, d.InstanceID, d.AccountID, d.CommitID, d.Generation, d.Status, d.ActivatedAt, d.RolledBackAt, d.ErrorMessage, d.CreatedAt)
	return err
}

func (p *Postgres) SaveDeployment(d Deployment) error {
	_, err := p.db.Exec(`INSERT INTO cf_stateguard_deployments(
		id,instance_id,account_id,commit_id,generation,status,activated_at,rolled_back_at,error_message,created_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		ON CONFLICT (id) DO UPDATE SET status=EXCLUDED.status,activated_at=EXCLUDED.activated_at,
		rolled_back_at=EXCLUDED.rolled_back_at,error_message=EXCLUDED.error_message`,
		d.ID, d.InstanceID, d.AccountID, d.CommitID, d.Generation, d.Status, d.ActivatedAt, d.RolledBackAt, d.ErrorMessage, d.CreatedAt)
	return err
}

func (p *Postgres) ListDeployments(instanceID string, limit int) ([]Deployment, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := p.db.Query(`SELECT id,instance_id,account_id,commit_id,generation,status,activated_at,rolled_back_at,error_message,created_at
		FROM cf_stateguard_deployments WHERE instance_id=$1 ORDER BY created_at DESC LIMIT $2`, instanceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Deployment, 0)
	for rows.Next() {
		var d Deployment
		var act, rb sql.NullTime
		if err := rows.Scan(&d.ID, &d.InstanceID, &d.AccountID, &d.CommitID, &d.Generation, &d.Status, &act, &rb, &d.ErrorMessage, &d.CreatedAt); err != nil {
			return nil, err
		}
		if act.Valid {
			t := act.Time.UTC()
			d.ActivatedAt = &t
		}
		if rb.Valid {
			t := rb.Time.UTC()
			d.RolledBackAt = &t
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (p *Postgres) AddVerification(v Verification) error {
	var detail any
	if v.Detail != "" {
		detail = json.RawMessage(v.Detail)
		if !json.Valid([]byte(v.Detail)) {
			b, _ := json.Marshal(map[string]string{"text": v.Detail})
			detail = json.RawMessage(b)
		}
	}
	_, err := p.db.Exec(`INSERT INTO cf_stateguard_verifications(instance_id,account_id,commit_id,result,drift_count,detail,created_at)
		VALUES($1,$2,$3,$4,$5,$6,$7)`, v.InstanceID, v.AccountID, v.CommitID, v.Result, v.DriftCount, detail, v.CreatedAt)
	return err
}

func (p *Postgres) ListVerifications(instanceID string, limit int) ([]Verification, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := p.db.Query(`SELECT id,instance_id,account_id,commit_id,result,drift_count,COALESCE(detail::text,''),created_at
		FROM cf_stateguard_verifications WHERE instance_id=$1 ORDER BY created_at DESC LIMIT $2`, instanceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Verification, 0)
	for rows.Next() {
		var v Verification
		if err := rows.Scan(&v.ID, &v.InstanceID, &v.AccountID, &v.CommitID, &v.Result, &v.DriftCount, &v.Detail, &v.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (p *Postgres) SaveSigningKey(k SigningKeyMeta) error {
	_, err := p.db.Exec(`INSERT INTO cf_stateguard_signing_keys(id,account_id,algorithm,public_key,status,created_at,revoked_at)
		VALUES($1,$2,$3,$4,$5,$6,$7)
		ON CONFLICT (id) DO UPDATE SET status=EXCLUDED.status,revoked_at=EXCLUDED.revoked_at`,
		k.ID, k.AccountID, k.Algorithm, k.PublicKey, k.Status, k.CreatedAt, k.RevokedAt)
	return err
}

func (p *Postgres) GetActiveSigningKey(accountID string) (SigningKeyMeta, error) {
	var k SigningKeyMeta
	var revoked sql.NullTime
	err := p.db.QueryRow(`SELECT id,account_id,algorithm,public_key,status,created_at,revoked_at
		FROM cf_stateguard_signing_keys WHERE account_id=$1 AND status='active' ORDER BY created_at DESC LIMIT 1`, accountID).Scan(
		&k.ID, &k.AccountID, &k.Algorithm, &k.PublicKey, &k.Status, &k.CreatedAt, &revoked)
	if err == sql.ErrNoRows {
		return SigningKeyMeta{}, ErrNotFound
	}
	if revoked.Valid {
		t := revoked.Time.UTC()
		k.RevokedAt = &t
	}
	return k, err
}

func (p *Postgres) GetSigningKey(id string) (SigningKeyMeta, error) {
	var k SigningKeyMeta
	var revoked sql.NullTime
	err := p.db.QueryRow(`SELECT id,account_id,algorithm,public_key,status,created_at,revoked_at
		FROM cf_stateguard_signing_keys WHERE id=$1`, id).Scan(
		&k.ID, &k.AccountID, &k.Algorithm, &k.PublicKey, &k.Status, &k.CreatedAt, &revoked)
	if err == sql.ErrNoRows {
		return SigningKeyMeta{}, ErrNotFound
	}
	if revoked.Valid {
		t := revoked.Time.UTC()
		k.RevokedAt = &t
	}
	return k, err
}

func (p *Postgres) ListStorageByAccount() (map[string]int64, error) {
	rows, err := p.db.Query(`SELECT COALESCE(NULLIF(account_id,''),'_'), COALESCE(SUM(storage_bytes),0)
		FROM cf_stateguard_settings GROUP BY 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var acct string
		var sum int64
		if err := rows.Scan(&acct, &sum); err != nil {
			return nil, err
		}
		out[acct] = sum
	}
	return out, rows.Err()
}
