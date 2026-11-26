// Package stateguard implements CloFix StateGuard trusted-state management metadata
// on the controller. Capture/verify/heal run on the worker host.
package stateguard

import (
	"errors"
	"time"
)

var (
	ErrNotFound      = errors.New("not found")
	ErrConflict      = errors.New("conflict")
	ErrDenied        = errors.New("access denied")
	ErrInvalidState  = errors.New("invalid lifecycle state")
	ErrNotReady      = errors.New("repository not ready")
	ErrAlreadyInit   = errors.New("already initialized")
	ErrQuotaExceeded = errors.New("stateguard storage quota exceeded")
)

// Protection modes (controller settings).
const (
	ModeDisabled = "disabled"
	ModeMonitor  = "monitor"
	ModeAutoHeal = "auto-heal"
	ModeStrict   = "strict"
)

// Lifecycle states.
const (
	LifeUninitialized  = "UNINITIALIZED"
	LifeInitializing   = "INITIALIZING"
	LifeDisabled       = "DISABLED"
	LifeReady          = "READY"
	LifeCapturing      = "CAPTURING"
	LifeCommitting     = "COMMITTING"
	LifePendingApprove = "PENDING_APPROVAL"
	LifePushing        = "PUSHING"
	LifeValidating     = "VALIDATING"
	LifeActivating     = "ACTIVATING"
	LifeProtected      = "PROTECTED"
	LifeVerifying      = "VERIFYING"
	LifeDriftDetected  = "DRIFT_DETECTED"
	LifeRecovering     = "RECOVERING"
	LifeRollingBack    = "ROLLING_BACK"
	LifeQuarantined    = "QUARANTINED"
	LifeDegraded       = "DEGRADED"
	LifeError          = "ERROR"
)

const (
	DefaultIntervalSeconds = 3600
	CommitLocal            = "local"
	CommitPushed           = "pushed"
	CommitSigned           = "signed"
	CommitActive           = "active"
	CommitSuperseded       = "superseded"
)

// Settings is per-VPS StateGuard configuration and live status.
type Settings struct {
	InstanceID       string     `json:"instance_id"`
	AccountID        string     `json:"account_id,omitempty"`
	Enabled          bool       `json:"enabled"`
	Mode             string     `json:"mode"`
	Lifecycle        string     `json:"lifecycle"`
	IntervalSeconds  int        `json:"interval_seconds"`
	StorageBytes     int64      `json:"storage_bytes"`
	CurrentCommitID  string     `json:"current_commit_id,omitempty"`
	CurrentGeneration int64     `json:"current_generation"`
	LastCaptureAt    *time.Time `json:"last_capture_at,omitempty"`
	LastVerifyAt     *time.Time `json:"last_verify_at,omitempty"`
	LastPushAt       *time.Time `json:"last_push_at,omitempty"`
	NextVerifyAt     *time.Time `json:"next_verify_at,omitempty"`
	WorkerID         string     `json:"worker_id,omitempty"`
	ErrorMessage     string     `json:"error_message,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

// RepositoryMeta tracks the per-VPS bare Git repo on the worker.
type RepositoryMeta struct {
	ID            string    `json:"id"`
	InstanceID    string    `json:"instance_id"`
	AccountID     string    `json:"account_id,omitempty"`
	WorkerID      string    `json:"worker_id,omitempty"`
	LocalPath     string    `json:"local_path,omitempty"`
	RemoteRef     string    `json:"remote_ref"`
	HeadCommitID  string    `json:"head_commit_id,omitempty"`
	InitializedAt time.Time `json:"initialized_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// Commit is a trusted-state revision (may be local-only until push/sign).
type Commit struct {
	ID           string       `json:"id"`
	InstanceID   string       `json:"instance_id"`
	AccountID    string       `json:"account_id,omitempty"`
	ParentID     string       `json:"parent_id,omitempty"`
	Message      string       `json:"message"`
	Author       string       `json:"author"`
	SessionID    string       `json:"session_id,omitempty"`
	ManifestHash string       `json:"manifest_hash,omitempty"`
	Status       string       `json:"status"`
	Generation   int64        `json:"generation"`
	SignatureKID string       `json:"signature_kid,omitempty"`
	SignedAt     *time.Time   `json:"signed_at,omitempty"`
	CreatedAt    time.Time    `json:"created_at"`
	// Changes is the recoverable file inventory frozen at commit time (one S3 object per commit).
	Changes []FileChange `json:"changes,omitempty"`
}

// FileChange is one path in a diff / pending changes list.
type FileChange struct {
	Path   string `json:"path"`
	Status string `json:"status"` // added | modified | deleted | unchanged
	OldHash string `json:"old_hash,omitempty"`
	NewHash string `json:"new_hash,omitempty"`
}

// DiffResult is working-tree / capture vs HEAD.
type DiffResult struct {
	InstanceID string       `json:"instance_id"`
	BaseCommit string       `json:"base_commit,omitempty"`
	Changes    []FileChange `json:"changes"`
	CapturedAt *time.Time   `json:"captured_at,omitempty"`
	Summary    string       `json:"summary,omitempty"`
	// RequestedMessage is set by guest `clofix stateguard request-commit "…"`.
	RequestedMessage string `json:"requested_message,omitempty"`
}

// Audit retention and page size for StateGuard audit logs.
const (
	AuditRetention = 30 * 24 * time.Hour
	AuditPageSize  = 15
)

// AuditEvent is a StateGuard audit row.
type AuditEvent struct {
	ID         int64     `json:"id"`
	At         time.Time `json:"at"`
	AccountID  string    `json:"account_id,omitempty"`
	InstanceID string    `json:"instance_id"`
	Actor      string    `json:"actor"`
	Action     string    `json:"action"`
	Result     string    `json:"result"`
	WorkerID   string    `json:"worker_id,omitempty"`
	Detail     string    `json:"detail,omitempty"`
}

// AuditPage is a paginated slice of audit events within the retention window.
type AuditPage struct {
	Events        []AuditEvent `json:"events"`
	Total         int          `json:"total"`
	Page          int          `json:"page"`
	Pages         int          `json:"pages"`
	Limit         int          `json:"limit"`
	RetentionDays int          `json:"retention_days"`
	Since         time.Time    `json:"since"`
}

// StatusBundle is the dashboard Overview payload.
type StatusBundle struct {
	Settings     Settings        `json:"settings"`
	Repository   *RepositoryMeta `json:"repository,omitempty"`
	PendingDiff  DiffResult      `json:"pending_diff"`
	Integrity    string          `json:"integrity_status"` // unknown | clean | drift | error
	StorageUsed  int64           `json:"storage_used_bytes"`
	StorageLimit int64           `json:"storage_limit_bytes,omitempty"` // 0 = unknown/unlimited unset
	CurrentCommit *Commit        `json:"current_commit,omitempty"`
}

// Artifact is a content-addressed blob reference (objectstore CAS).
type Artifact struct {
	ID          string    `json:"id"`
	InstanceID  string    `json:"instance_id"`
	AccountID   string    `json:"account_id,omitempty"`
	CommitID    string    `json:"commit_id,omitempty"`
	ContentHash string    `json:"content_hash"`
	SizeBytes   int64     `json:"size_bytes"`
	ContentType string    `json:"content_type,omitempty"`
	StorageKey  string    `json:"storage_key,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

// Deployment tracks activation of a signed commit.
type Deployment struct {
	ID           string     `json:"id"`
	InstanceID   string     `json:"instance_id"`
	AccountID    string     `json:"account_id,omitempty"`
	CommitID     string     `json:"commit_id"`
	Generation   int64      `json:"generation"`
	Status       string     `json:"status"` // pending | active | rolled_back | failed
	ActivatedAt  *time.Time `json:"activated_at,omitempty"`
	RolledBackAt *time.Time `json:"rolled_back_at,omitempty"`
	ErrorMessage string     `json:"error_message,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
}

// Verification is one reconcile / drift check result.
type Verification struct {
	ID         int64     `json:"id"`
	InstanceID string    `json:"instance_id"`
	AccountID  string    `json:"account_id,omitempty"`
	CommitID   string    `json:"commit_id,omitempty"`
	Result     string    `json:"result"` // clean | drift | error
	DriftCount int       `json:"drift_count"`
	Detail     string    `json:"detail,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

// SigningKeyMeta is public metadata only (private key stays outside DB).
type SigningKeyMeta struct {
	ID        string     `json:"id"`
	AccountID string     `json:"account_id,omitempty"`
	Algorithm string     `json:"algorithm"`
	PublicKey string     `json:"public_key"`
	Status    string     `json:"status"` // active | revoked
	CreatedAt time.Time  `json:"created_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

// Drift classes (Phase 3).
const (
	DriftConfig   = "config"
	DriftPackage  = "package"
	DriftBinary   = "binary"
	DriftService  = "service"
	DriftUser     = "user"
	DriftNetwork  = "network"
	DriftSecret   = "secret"
	DriftUnknown  = "unknown"
)

const (
	DeployPending    = "pending"
	DeployActive     = "active"
	DeployRolledBack = "rolled_back"
	DeployFailed     = "failed"
	VerifyClean      = "clean"
	VerifyDrift      = "drift"
	VerifyError      = "error"
)
