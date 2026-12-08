//go:build postgres

package connectx

import (
	"database/sql"
	"time"

	"github.com/clofix/connectx/pairing"
)

// Postgres stores pairing keys in cf_connectx_pairing.
type Postgres struct {
	DB *sql.DB
}

func NewPostgres(db *sql.DB) *Postgres { return &Postgres{DB: db} }

func (p *Postgres) EnsureSchema() error {
	_, err := p.DB.Exec(`
CREATE TABLE IF NOT EXISTS cf_connectx_pairing (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL DEFAULT '',
    instance_id TEXT NOT NULL,
    admin_route TEXT NOT NULL DEFAULT 'C9X1',
    token_hash TEXT NOT NULL,
    key_display TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'unused',
    challenge_id TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS cf_connectx_pairing_instance ON cf_connectx_pairing(instance_id, created_at DESC);
CREATE INDEX IF NOT EXISTS cf_connectx_pairing_hash ON cf_connectx_pairing(token_hash);
`)
	return err
}

func (p *Postgres) Save(r pairing.Record) error {
	_, err := p.DB.Exec(`
INSERT INTO cf_connectx_pairing(id, account_id, instance_id, admin_route, token_hash, key_display, status, challenge_id, created_at, expires_at, used_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
ON CONFLICT(id) DO UPDATE SET
  status=EXCLUDED.status, challenge_id=EXCLUDED.challenge_id, used_at=EXCLUDED.used_at`,
		r.ID, r.AccountID, r.InstanceID, r.AdminRoute, r.TokenHash, r.KeyDisplay, r.Status, r.ChallengeID,
		r.CreatedAt, r.ExpiresAt, r.UsedAt,
	)
	return err
}

func scanRec(row interface{ Scan(...any) error }) (pairing.Record, error) {
	var r pairing.Record
	var used sql.NullTime
	err := row.Scan(&r.ID, &r.AccountID, &r.InstanceID, &r.AdminRoute, &r.TokenHash, &r.KeyDisplay,
		&r.Status, &r.ChallengeID, &r.CreatedAt, &r.ExpiresAt, &used)
	if err != nil {
		return pairing.Record{}, err
	}
	if used.Valid {
		t := used.Time.UTC()
		r.UsedAt = &t
	}
	r.RefreshStatus(time.Now().UTC())
	return r, nil
}

func (p *Postgres) Get(id string) (pairing.Record, error) {
	row := p.DB.QueryRow(`SELECT id, account_id, instance_id, admin_route, token_hash, key_display, status, challenge_id, created_at, expires_at, used_at
FROM cf_connectx_pairing WHERE id=$1`, id)
	r, err := scanRec(row)
	if err == sql.ErrNoRows {
		return pairing.Record{}, pairing.ErrNotFound
	}
	return r, err
}

func (p *Postgres) GetByTokenHash(hash string) (pairing.Record, error) {
	row := p.DB.QueryRow(`SELECT id, account_id, instance_id, admin_route, token_hash, key_display, status, challenge_id, created_at, expires_at, used_at
FROM cf_connectx_pairing WHERE token_hash=$1 ORDER BY created_at DESC LIMIT 1`, hash)
	r, err := scanRec(row)
	if err == sql.ErrNoRows {
		return pairing.Record{}, pairing.ErrNotFound
	}
	return r, err
}

func (p *Postgres) ListByInstance(instanceID string, limit int) ([]pairing.Record, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := p.DB.Query(`SELECT id, account_id, instance_id, admin_route, token_hash, key_display, status, challenge_id, created_at, expires_at, used_at
FROM cf_connectx_pairing WHERE instance_id=$1 ORDER BY created_at DESC LIMIT $2`, instanceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]pairing.Record, 0)
	for rows.Next() {
		r, err := scanRec(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *Postgres) MarkPending(id, challengeID string, now time.Time) (pairing.Record, error) {
	r, err := p.Get(id)
	if err != nil {
		return pairing.Record{}, err
	}
	if r.Status == "expired" || now.After(r.ExpiresAt) {
		r.Status = "expired"
		_ = p.Save(r)
		return pairing.Record{}, pairing.ErrExpired
	}
	if r.Status != "unused" {
		return pairing.Record{}, pairing.ErrUsed
	}
	r.Status = "pending"
	r.ChallengeID = challengeID
	r.UsedAt = &now
	r.KeyDisplay = ""
	if err := p.Save(r); err != nil {
		return pairing.Record{}, err
	}
	return r, nil
}

func (p *Postgres) MarkUsed(id string, now time.Time) (pairing.Record, error) {
	r, err := p.Get(id)
	if err != nil {
		return pairing.Record{}, err
	}
	r.Status = "used"
	r.UsedAt = &now
	r.KeyDisplay = ""
	if err := p.Save(r); err != nil {
		return pairing.Record{}, err
	}
	return r, nil
}

func (p *Postgres) Delete(id string) error {
	res, err := p.DB.Exec(`DELETE FROM cf_connectx_pairing WHERE id=$1`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return pairing.ErrNotFound
	}
	return nil
}

func (p *Postgres) ExpireStale(now time.Time) (int, error) {
	res, err := p.DB.Exec(`DELETE FROM cf_connectx_pairing WHERE expires_at < $1 OR status='expired'`, now)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}
