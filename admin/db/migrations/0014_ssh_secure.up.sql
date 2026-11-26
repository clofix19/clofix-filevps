-- CloFix Secure SSH Access: pending challenges, hashed OTPs, authorized sessions, audit events.
CREATE TABLE IF NOT EXISTS cf_ssh_challenges (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL DEFAULT '',
    instance_id TEXT NOT NULL,
    worker_id TEXT NOT NULL DEFAULT '',
    username TEXT NOT NULL DEFAULT 'root',
    source_ip TEXT NOT NULL DEFAULT '',
    key_fingerprint TEXT NOT NULL DEFAULT '',
    auth_method TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INT NOT NULL DEFAULT 0,
    max_attempts INT NOT NULL DEFAULT 3,
    otp_hash TEXT NOT NULL DEFAULT '',
    otp_expires_at TIMESTAMPTZ,
    otp_generated_by TEXT NOT NULL DEFAULT '',
    otp_generated_at TIMESTAMPTZ,
    session_id TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS cf_ssh_challenges_instance_status ON cf_ssh_challenges(instance_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS cf_ssh_challenges_expires ON cf_ssh_challenges(expires_at);

CREATE TABLE IF NOT EXISTS cf_ssh_sessions (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL DEFAULT '',
    instance_id TEXT NOT NULL,
    worker_id TEXT NOT NULL DEFAULT '',
    challenge_id TEXT NOT NULL DEFAULT '',
    username TEXT NOT NULL DEFAULT 'root',
    source_ip TEXT NOT NULL DEFAULT '',
    key_fingerprint TEXT NOT NULL DEFAULT '',
    authorized_by TEXT NOT NULL DEFAULT '',
    write_layer TEXT NOT NULL DEFAULT 'authorized',
    status TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    idle_expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    revoke_reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS cf_ssh_sessions_instance_status ON cf_ssh_sessions(instance_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS cf_ssh_sessions_expires ON cf_ssh_sessions(expires_at);

CREATE TABLE IF NOT EXISTS cf_ssh_access_events (
    id BIGSERIAL PRIMARY KEY,
    at TIMESTAMPTZ NOT NULL DEFAULT now(),
    account_id TEXT NOT NULL DEFAULT '',
    instance_id TEXT NOT NULL DEFAULT '',
    challenge_id TEXT NOT NULL DEFAULT '',
    session_id TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    result TEXT NOT NULL DEFAULT '',
    source_ip TEXT NOT NULL DEFAULT '',
    detail JSONB
);
CREATE INDEX IF NOT EXISTS cf_ssh_access_events_instance_at ON cf_ssh_access_events(instance_id, at DESC);
