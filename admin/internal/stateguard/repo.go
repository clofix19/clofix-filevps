package stateguard

import "time"

// Repository persists StateGuard controller metadata.
type Repository interface {
	EnsureSchema() error

	GetSettings(instanceID string) (Settings, error)
	SaveSettings(s Settings) error
	ListEnabledDue(now time.Time, limit int) ([]Settings, error)

	GetRepository(instanceID string) (RepositoryMeta, error)
	SaveRepository(r RepositoryMeta) error

	AddCommit(c Commit) error
	SaveCommit(c Commit) error
	ListCommits(instanceID string, limit int) ([]Commit, error)
	GetCommit(id string) (Commit, error)

	SavePendingDiff(instanceID string, d DiffResult) error
	GetPendingDiff(instanceID string) (DiffResult, error)

	AddArtifact(a Artifact) error
	GetArtifactByHash(accountID, contentHash string) (Artifact, error)
	GetArtifactByCommit(commitID string) (Artifact, error)
	ListArtifacts(instanceID string, limit int) ([]Artifact, error)
	SumArtifactBytes(accountID string) (int64, error)

	AddDeployment(d Deployment) error
	SaveDeployment(d Deployment) error
	ListDeployments(instanceID string, limit int) ([]Deployment, error)

	AddVerification(v Verification) error
	ListVerifications(instanceID string, limit int) ([]Verification, error)

	SaveSigningKey(k SigningKeyMeta) error
	GetActiveSigningKey(accountID string) (SigningKeyMeta, error)
	GetSigningKey(id string) (SigningKeyMeta, error)

	AddAudit(e AuditEvent) error
	ListAudit(instanceID string, limit int) ([]AuditEvent, error)
	ListAuditPage(instanceID string, since time.Time, page, limit int) (events []AuditEvent, total int, err error)
	DeleteAuditBefore(before time.Time) (int64, error)

	SetStorageBytes(instanceID string, bytes int64, now time.Time) error
	ListStorageByAccount() (map[string]int64, error)
}
