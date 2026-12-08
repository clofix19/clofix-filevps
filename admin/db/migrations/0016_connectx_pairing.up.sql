-- CloFix ConnectX pairing keys (CF-… shown on Secure SSH panel).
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
CREATE INDEX IF NOT EXISTS cf_connectx_pairing_status ON cf_connectx_pairing(status, expires_at);
