package stateguard

import (
	"sync"
	"time"
)

// Memory is an in-process repository for tests and non-postgres builds.
type Memory struct {
	mu            sync.Mutex
	settings      map[string]Settings
	repos         map[string]RepositoryMeta
	commits       map[string]Commit
	diffs         map[string]DiffResult
	artifacts     map[string]Artifact
	deployments   map[string]Deployment
	verifications []Verification
	verifySeq     int64
	keys          map[string]SigningKeyMeta
	audit         []AuditEvent
	auditSeq      int64
}

func NewMemory() *Memory {
	return &Memory{
		settings:  map[string]Settings{},
		repos:     map[string]RepositoryMeta{},
		commits:   map[string]Commit{},
		diffs:     map[string]DiffResult{},
		artifacts: map[string]Artifact{},
		deployments: map[string]Deployment{},
		keys:      map[string]SigningKeyMeta{},
	}
}

func (m *Memory) EnsureSchema() error { return nil }

func (m *Memory) GetSettings(instanceID string) (Settings, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.settings[instanceID]
	if !ok {
		return Settings{}, ErrNotFound
	}
	return s, nil
}

func (m *Memory) SaveSettings(s Settings) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.settings[s.InstanceID] = s
	return nil
}

func (m *Memory) ListEnabledDue(now time.Time, limit int) ([]Settings, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if limit <= 0 {
		limit = 100
	}
	out := make([]Settings, 0)
	for _, s := range m.settings {
		if !s.Enabled {
			continue
		}
		if s.NextVerifyAt == nil || !s.NextVerifyAt.After(now) {
			out = append(out, s)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (m *Memory) GetRepository(instanceID string) (RepositoryMeta, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.repos[instanceID]
	if !ok {
		return RepositoryMeta{}, ErrNotFound
	}
	return r, nil
}

func (m *Memory) SaveRepository(r RepositoryMeta) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.repos[r.InstanceID] = r
	return nil
}

func (m *Memory) AddCommit(c Commit) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.commits[c.ID]; ok {
		return ErrConflict
	}
	m.commits[c.ID] = c
	return nil
}

func (m *Memory) SaveCommit(c Commit) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.commits[c.ID] = c
	return nil
}

func (m *Memory) ListCommits(instanceID string, limit int) ([]Commit, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if limit <= 0 {
		limit = 50
	}
	out := make([]Commit, 0)
	for _, c := range m.commits {
		if c.InstanceID == instanceID {
			out = append(out, c)
		}
	}
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j].CreatedAt.After(out[i].CreatedAt) {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *Memory) GetCommit(id string) (Commit, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.commits[id]
	if !ok {
		return Commit{}, ErrNotFound
	}
	return c, nil
}

func (m *Memory) SavePendingDiff(instanceID string, d DiffResult) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d.InstanceID = instanceID
	m.diffs[instanceID] = d
	return nil
}

func (m *Memory) GetPendingDiff(instanceID string) (DiffResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.diffs[instanceID]
	if !ok {
		return DiffResult{InstanceID: instanceID, Changes: []FileChange{}}, nil
	}
	return d, nil
}

func (m *Memory) AddArtifact(a Artifact) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, existing := range m.artifacts {
		if existing.CommitID != "" && existing.CommitID == a.CommitID {
			delete(m.artifacts, id)
			break
		}
	}
	m.artifacts[a.ID] = a
	return nil
}

func (m *Memory) GetArtifactByHash(accountID, contentHash string) (Artifact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, a := range m.artifacts {
		if a.AccountID == accountID && a.ContentHash == contentHash {
			return a, nil
		}
	}
	return Artifact{}, ErrNotFound
}

func (m *Memory) GetArtifactByCommit(commitID string) (Artifact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, a := range m.artifacts {
		if a.CommitID == commitID {
			return a, nil
		}
	}
	return Artifact{}, ErrNotFound
}

func (m *Memory) ListArtifacts(instanceID string, limit int) ([]Artifact, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if limit <= 0 {
		limit = 100
	}
	out := make([]Artifact, 0)
	for _, a := range m.artifacts {
		if a.InstanceID == instanceID {
			out = append(out, a)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (m *Memory) SumArtifactBytes(accountID string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var sum int64
	seen := map[string]bool{}
	for _, a := range m.artifacts {
		if a.AccountID != accountID {
			continue
		}
		if seen[a.ContentHash] {
			continue
		}
		seen[a.ContentHash] = true
		sum += a.SizeBytes
	}
	return sum, nil
}

func (m *Memory) AddDeployment(d Deployment) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.deployments[d.ID]; ok {
		return ErrConflict
	}
	m.deployments[d.ID] = d
	return nil
}

func (m *Memory) SaveDeployment(d Deployment) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.deployments[d.ID] = d
	return nil
}

func (m *Memory) ListDeployments(instanceID string, limit int) ([]Deployment, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if limit <= 0 {
		limit = 50
	}
	out := make([]Deployment, 0)
	for _, d := range m.deployments {
		if d.InstanceID == instanceID {
			out = append(out, d)
		}
	}
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j].CreatedAt.After(out[i].CreatedAt) {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *Memory) AddVerification(v Verification) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.verifySeq++
	v.ID = m.verifySeq
	if v.CreatedAt.IsZero() {
		v.CreatedAt = time.Now().UTC()
	}
	m.verifications = append(m.verifications, v)
	return nil
}

func (m *Memory) ListVerifications(instanceID string, limit int) ([]Verification, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if limit <= 0 {
		limit = 50
	}
	out := make([]Verification, 0)
	for i := len(m.verifications) - 1; i >= 0 && len(out) < limit; i-- {
		if m.verifications[i].InstanceID == instanceID {
			out = append(out, m.verifications[i])
		}
	}
	return out, nil
}

func (m *Memory) SaveSigningKey(k SigningKeyMeta) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.keys[k.ID] = k
	return nil
}

func (m *Memory) GetActiveSigningKey(accountID string) (SigningKeyMeta, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, k := range m.keys {
		if k.AccountID == accountID && k.Status == "active" {
			return k, nil
		}
	}
	// fall back to empty-account global key
	for _, k := range m.keys {
		if k.AccountID == "" && k.Status == "active" {
			return k, nil
		}
	}
	return SigningKeyMeta{}, ErrNotFound
}

func (m *Memory) GetSigningKey(id string) (SigningKeyMeta, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.keys[id]
	if !ok {
		return SigningKeyMeta{}, ErrNotFound
	}
	return k, nil
}

func (m *Memory) AddAudit(e AuditEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.auditSeq++
	e.ID = m.auditSeq
	if e.At.IsZero() {
		e.At = time.Now().UTC()
	}
	m.audit = append(m.audit, e)
	return nil
}

func (m *Memory) ListAudit(instanceID string, limit int) ([]AuditEvent, error) {
	if limit <= 0 {
		limit = AuditPageSize
	}
	since := time.Now().UTC().Add(-AuditRetention)
	events, _, err := m.ListAuditPage(instanceID, since, 1, limit)
	return events, err
}

func (m *Memory) ListAuditPage(instanceID string, since time.Time, page, limit int) ([]AuditEvent, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if limit <= 0 {
		limit = AuditPageSize
	}
	if page < 1 {
		page = 1
	}
	matched := make([]AuditEvent, 0)
	for i := len(m.audit) - 1; i >= 0; i-- {
		e := m.audit[i]
		if e.InstanceID != instanceID {
			continue
		}
		if e.At.Before(since) {
			continue
		}
		matched = append(matched, e)
	}
	total := len(matched)
	start := (page - 1) * limit
	if start >= total {
		return []AuditEvent{}, total, nil
	}
	end := start + limit
	if end > total {
		end = total
	}
	return append([]AuditEvent(nil), matched[start:end]...), total, nil
}

func (m *Memory) DeleteAuditBefore(before time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	kept := m.audit[:0]
	var n int64
	for _, e := range m.audit {
		if e.At.Before(before) {
			n++
			continue
		}
		kept = append(kept, e)
	}
	m.audit = kept
	return n, nil
}

func (m *Memory) SetStorageBytes(instanceID string, bytes int64, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.settings[instanceID]
	if !ok {
		return ErrNotFound
	}
	s.StorageBytes = bytes
	s.UpdatedAt = now
	m.settings[instanceID] = s
	return nil
}

func (m *Memory) ListStorageByAccount() (map[string]int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]int64{}
	for _, s := range m.settings {
		acct := s.AccountID
		if acct == "" {
			acct = "_"
		}
		out[acct] += s.StorageBytes
	}
	return out, nil
}
