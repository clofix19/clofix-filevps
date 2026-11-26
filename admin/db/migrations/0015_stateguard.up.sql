-- CloFix StateGuard: trusted-state settings, repos, commits, artifacts, audit.
CREATE TABLE IF NOT EXISTS cf_stateguard_settings (
    instance_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL DEFAULT '',
    enabled BOOLEAN NOT NULL DEFAULT false,
    mode TEXT NOT NULL DEFAULT 'disabled',
    lifecycle TEXT NOT NULL DEFAULT 'UNINITIALIZED',
    interval_seconds INT NOT NULL DEFAULT 3600,
    storage_bytes BIGINT NOT NULL DEFAULT 0,
    current_commit_id TEXT NOT NULL DEFAULT '',
    current_generation BIGINT NOT NULL DEFAULT 0,
    last_capture_at TIMESTAMPTZ,
    last_verify_at TIMESTAMPTZ,
    last_push_at TIMESTAMPTZ,
    next_verify_at TIMESTAMPTZ,
    worker_id TEXT NOT NULL DEFAULT '',
    error_message TEXT NOT NULL DEFAULT '',
    pending_diff JSONB NOT NULL DEFAULT '{"instance_id":"","changes":[]}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS cf_stateguard_settings_account ON cf_stateguard_settings(account_id);
CREATE INDEX IF NOT EXISTS cf_stateguard_settings_lifecycle ON cf_stateguard_settings(lifecycle);

CREATE TABLE IF NOT EXISTS cf_stateguard_repositories (
    id TEXT PRIMARY KEY,
    instance_id TEXT NOT NULL UNIQUE,
    account_id TEXT NOT NULL DEFAULT '',
    worker_id TEXT NOT NULL DEFAULT '',
    local_path TEXT NOT NULL DEFAULT '',
    remote_ref TEXT NOT NULL DEFAULT 'refs/heads/main',
    head_commit_id TEXT NOT NULL DEFAULT '',
    initialized_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS cf_stateguard_repos_account ON cf_stateguard_repositories(account_id);

CREATE TABLE IF NOT EXISTS cf_stateguard_commits (
    id TEXT PRIMARY KEY,
    instance_id TEXT NOT NULL,
    account_id TEXT NOT NULL DEFAULT '',
    parent_id TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL DEFAULT '',
    author TEXT NOT NULL DEFAULT '',
    session_id TEXT NOT NULL DEFAULT '',
    manifest_hash TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'local',
    generation BIGINT NOT NULL DEFAULT 0,
    signature_kid TEXT NOT NULL DEFAULT '',
    signed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS cf_stateguard_commits_instance ON cf_stateguard_commits(instance_id, created_at DESC);

CREATE TABLE IF NOT EXISTS cf_stateguard_manifests (
    commit_id TEXT PRIMARY KEY,
    instance_id TEXT NOT NULL,
    account_id TEXT NOT NULL DEFAULT '',
    body JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS cf_stateguard_manifests_instance ON cf_stateguard_manifests(instance_id);

CREATE TABLE IF NOT EXISTS cf_stateguard_artifacts (
    id TEXT PRIMARY KEY,
    instance_id TEXT NOT NULL,
    account_id TEXT NOT NULL DEFAULT '',
    commit_id TEXT NOT NULL DEFAULT '',
    content_hash TEXT NOT NULL,
    size_bytes BIGINT NOT NULL DEFAULT 0,
    content_type TEXT NOT NULL DEFAULT '',
    storage_key TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS cf_stateguard_artifacts_hash ON cf_stateguard_artifacts(account_id, content_hash);
CREATE INDEX IF NOT EXISTS cf_stateguard_artifacts_instance ON cf_stateguard_artifacts(instance_id);

CREATE TABLE IF NOT EXISTS cf_stateguard_deployments (
    id TEXT PRIMARY KEY,
    instance_id TEXT NOT NULL,
    account_id TEXT NOT NULL DEFAULT '',
    commit_id TEXT NOT NULL,
    generation BIGINT NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'pending',
    activated_at TIMESTAMPTZ,
    rolled_back_at TIMESTAMPTZ,
    error_message TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS cf_stateguard_deployments_instance ON cf_stateguard_deployments(instance_id, created_at DESC);

CREATE TABLE IF NOT EXISTS cf_stateguard_verifications (
    id BIGSERIAL PRIMARY KEY,
    instance_id TEXT NOT NULL,
    account_id TEXT NOT NULL DEFAULT '',
    commit_id TEXT NOT NULL DEFAULT '',
    result TEXT NOT NULL DEFAULT '',
    drift_count INT NOT NULL DEFAULT 0,
    detail JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS cf_stateguard_verifications_instance ON cf_stateguard_verifications(instance_id, created_at DESC);

CREATE TABLE IF NOT EXISTS cf_stateguard_audit_logs (
    id BIGSERIAL PRIMARY KEY,
    at TIMESTAMPTZ NOT NULL DEFAULT now(),
    account_id TEXT NOT NULL DEFAULT '',
    instance_id TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    result TEXT NOT NULL DEFAULT '',
    worker_id TEXT NOT NULL DEFAULT '',
    detail JSONB
);
CREATE INDEX IF NOT EXISTS cf_stateguard_audit_instance_at ON cf_stateguard_audit_logs(instance_id, at DESC);

CREATE TABLE IF NOT EXISTS cf_stateguard_signing_keys (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL DEFAULT '',
    algorithm TEXT NOT NULL DEFAULT 'ed25519',
    public_key TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS cf_stateguard_signing_keys_account ON cf_stateguard_signing_keys(account_id, status);
