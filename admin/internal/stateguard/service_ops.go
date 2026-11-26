package stateguard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// CommitRequest creates a local trusted-state commit from pending changes.
type CommitRequest struct {
	InstanceID string
	Message    string
	Author     string
	SessionID  string
	Paths      []string // optional stage filter; empty = all pending
}

// PushResult is returned after sign + CAS registration (object upload may be done by server).
type PushResult struct {
	Commit   Commit   `json:"commit"`
	Artifact Artifact `json:"artifact"`
	Signature string  `json:"signature,omitempty"`
	Status   StatusBundle `json:"status"`
}

func (s *Service) withSigner(signer Signer) Signer {
	if signer != nil {
		return signer
	}
	return NewMemorySigner(s.Repo)
}

// History returns recent commits.
func (s *Service) History(instanceID string, limit int) ([]Commit, error) {
	if _, err := s.Repo.GetSettings(instanceID); err != nil {
		return nil, err
	}
	return s.Repo.ListCommits(instanceID, limit)
}

// Audit returns recent audit events within the retention window.
func (s *Service) Audit(instanceID string, limit int) ([]AuditEvent, error) {
	page, err := s.AuditPage(instanceID, 1, limit)
	if err != nil {
		return nil, err
	}
	return page.Events, nil
}

// AuditPage returns a paginated audit slice (15/page default) and prunes logs older than 30 days.
func (s *Service) AuditPage(instanceID string, page, limit int) (AuditPage, error) {
	now := time.Now().UTC()
	_, _ = s.Repo.DeleteAuditBefore(now.Add(-AuditRetention))
	if limit <= 0 {
		limit = AuditPageSize
	}
	if page < 1 {
		page = 1
	}
	since := now.Add(-AuditRetention)
	events, total, err := s.Repo.ListAuditPage(instanceID, since, page, limit)
	if err != nil {
		return AuditPage{}, err
	}
	pages := 0
	if total > 0 {
		pages = (total + limit - 1) / limit
	}
	if page > pages && pages > 0 {
		page = pages
		events, total, err = s.Repo.ListAuditPage(instanceID, since, page, limit)
		if err != nil {
			return AuditPage{}, err
		}
	}
	if events == nil {
		events = []AuditEvent{}
	}
	return AuditPage{
		Events: events, Total: total, Page: page, Pages: pages, Limit: limit,
		RetentionDays: int(AuditRetention / (24 * time.Hour)), Since: since,
	}, nil
}

// Commit freezes pending diff into a local commit (secret-scanned).
func (s *Service) Commit(req CommitRequest) (Commit, error) {
	st, err := s.Repo.GetSettings(req.InstanceID)
	if err != nil {
		return Commit{}, err
	}
	switch st.Lifecycle {
	case LifeReady, LifeProtected, LifeDriftDetected, LifePendingApprove, LifeDegraded:
	default:
		if st.Lifecycle == LifeUninitialized {
			return Commit{}, ErrNotReady
		}
	}
	diff, err := s.Repo.GetPendingDiff(req.InstanceID)
	if err != nil {
		return Commit{}, err
	}
	changes := diff.Changes
	if len(req.Paths) > 0 {
		want := map[string]bool{}
		for _, p := range req.Paths {
			want[p] = true
		}
		filtered := make([]FileChange, 0)
		for _, c := range changes {
			if want[c.Path] {
				filtered = append(filtered, c)
			}
		}
		changes = filtered
	}
	if len(changes) == 0 {
		return Commit{}, fmt.Errorf("%w: nothing to commit", ErrInvalidState)
	}
	if err := RejectPlaintextSecrets(changes); err != nil {
		return Commit{}, err
	}
	now := time.Now().UTC()
	st.Lifecycle = LifeCommitting
	st.UpdatedAt = now
	_ = s.Repo.SaveSettings(st)

	id, err := newID("sgc-")
	if err != nil {
		return Commit{}, err
	}
	msg := req.Message
	if msg == "" {
		msg = "StateGuard trusted state"
	}
	c := Commit{
		ID: id, InstanceID: req.InstanceID, AccountID: st.AccountID,
		ParentID: st.CurrentCommitID, Message: msg, Author: req.Author,
		SessionID: req.SessionID, ManifestHash: ManifestHashFromChanges(changes),
		Status: CommitLocal, Generation: st.CurrentGeneration + 1, CreatedAt: now,
		Changes: append([]FileChange(nil), changes...),
	}
	if err := s.Repo.AddCommit(c); err != nil {
		return Commit{}, err
	}
	if repo, err := s.Repo.GetRepository(req.InstanceID); err == nil {
		repo.HeadCommitID = c.ID
		repo.UpdatedAt = now
		_ = s.Repo.SaveRepository(repo)
	}
	// clear committed paths from pending
	remaining := make([]FileChange, 0)
	committed := map[string]bool{}
	for _, ch := range changes {
		committed[ch.Path] = true
	}
	for _, ch := range diff.Changes {
		if !committed[ch.Path] {
			remaining = append(remaining, ch)
		}
	}
	_ = s.Repo.SavePendingDiff(req.InstanceID, DiffResult{InstanceID: req.InstanceID, Changes: remaining, BaseCommit: c.ID})

	st.Lifecycle = LifePendingApprove
	st.UpdatedAt = now
	_ = s.Repo.SaveSettings(st)
	body, _ := json.Marshal(map[string]any{"commit_id": c.ID, "files": len(changes)})
	_ = s.Repo.AddAudit(AuditEvent{
		At: now, AccountID: st.AccountID, InstanceID: req.InstanceID, Actor: req.Author,
		Action: "stateguard.commit", Result: "ok", Detail: string(body),
	})
	return c, nil
}

// Push signs the commit, registers a CAS artifact record, and marks pushed/signed.
// Object bytes are provided by the caller (server uploads to objectstore).
func (s *Service) Push(instanceID, commitID, actor string, artifactBytes []byte, storageKey string, signer Signer) (PushResult, error) {
	st, err := s.Repo.GetSettings(instanceID)
	if err != nil {
		return PushResult{}, err
	}
	c, err := s.Repo.GetCommit(commitID)
	if err != nil {
		return PushResult{}, err
	}
	if c.InstanceID != instanceID {
		return PushResult{}, ErrDenied
	}
	if c.Status != CommitLocal && c.Status != CommitPushed {
		if c.Status == CommitSigned || c.Status == CommitActive {
			return PushResult{Commit: c}, nil
		}
		return PushResult{}, ErrInvalidState
	}
	now := time.Now().UTC()
	st.Lifecycle = LifePushing
	st.UpdatedAt = now
	_ = s.Repo.SaveSettings(st)

	if len(artifactBytes) == 0 {
		payload, _, e := BuildSnapshotJSON(c)
		if e != nil {
			return PushResult{}, e
		}
		artifactBytes = payload
	}
	sum := sha256.Sum256(artifactBytes)
	hash := hex.EncodeToString(sum[:])
	if storageKey == "" {
		storageKey = ObjectKey(st.AccountID, instanceID, c.ID, c.Message)
	}
	art, err := s.Repo.GetArtifactByCommit(c.ID)
	if err == ErrNotFound {
		aid, e := newID("sga-")
		if e != nil {
			return PushResult{}, e
		}
		art = Artifact{
			ID: aid, InstanceID: instanceID, AccountID: st.AccountID, CommitID: c.ID,
			ContentHash: hash, SizeBytes: int64(len(artifactBytes)),
			ContentType: "application/vnd.clofix.stateguard+json", StorageKey: storageKey, CreatedAt: now,
		}
	} else if err != nil {
		return PushResult{}, err
	} else {
		art.ContentHash = hash
		art.SizeBytes = int64(len(artifactBytes))
		art.StorageKey = storageKey
		art.ContentType = "application/vnd.clofix.stateguard+json"
	}
	if e := s.Repo.AddArtifact(art); e != nil && e != ErrConflict {
		return PushResult{}, e
	}

	sg := s.withSigner(signer)
	key, err := sg.EnsureKey(st.AccountID)
	if err != nil {
		return PushResult{}, err
	}
	signBody, _ := EncodeSignPayload(CommitSignPayload{
		TenantID: st.AccountID, InstanceID: instanceID, CommitID: c.ID,
		ManifestHash: c.ManifestHash, Artifacts: []string{hash},
		Generation: c.Generation, Author: actor,
	})
	sig, err := sg.SignPayload(key.ID, signBody)
	if err != nil {
		return PushResult{}, err
	}
	c.Status = CommitSigned
	c.SignatureKID = key.ID
	c.SignedAt = &now
	_ = s.Repo.SaveCommit(c)

	used, _ := s.Repo.SumArtifactBytes(st.AccountID)
	_ = s.Repo.SetStorageBytes(instanceID, art.SizeBytes+st.StorageBytes, now)
	st.StorageBytes = art.SizeBytes + st.StorageBytes
	if used > 0 {
		// keep instance counter as sum of its artifacts when available
		arts, _ := s.Repo.ListArtifacts(instanceID, 10000)
		var instSum int64
		for _, a := range arts {
			instSum += a.SizeBytes
		}
		st.StorageBytes = instSum
		_ = s.Repo.SetStorageBytes(instanceID, instSum, now)
	}
	st.LastPushAt = &now
	st.Lifecycle = LifeValidating
	st.UpdatedAt = now
	_ = s.Repo.SaveSettings(st)
	_ = s.Repo.AddAudit(AuditEvent{
		At: now, AccountID: st.AccountID, InstanceID: instanceID, Actor: actor,
		Action: "stateguard.push", Result: "ok",
		Detail: fmt.Sprintf(`{"commit_id":%q,"artifact":%q,"kid":%q}`, c.ID, art.ID, key.ID),
	})
	status, _ := s.Status(instanceID)
	return PushResult{Commit: c, Artifact: art, Signature: sig, Status: status}, nil
}

// Activate marks a signed commit as the live trusted generation and records a deployment.
func (s *Service) Activate(instanceID, commitID, actor string) (Deployment, error) {
	st, err := s.Repo.GetSettings(instanceID)
	if err != nil {
		return Deployment{}, err
	}
	c, err := s.Repo.GetCommit(commitID)
	if err != nil {
		return Deployment{}, err
	}
	if c.InstanceID != instanceID {
		return Deployment{}, ErrDenied
	}
	if c.Status != CommitSigned && c.Status != CommitPushed && c.Status != CommitActive {
		return Deployment{}, fmt.Errorf("%w: commit must be signed before activate", ErrInvalidState)
	}
	now := time.Now().UTC()
	st.Lifecycle = LifeActivating
	st.UpdatedAt = now
	_ = s.Repo.SaveSettings(st)

	// supersede previous active
	prev, _ := s.Repo.ListCommits(instanceID, 100)
	for _, p := range prev {
		if p.Status == CommitActive && p.ID != c.ID {
			p.Status = CommitSuperseded
			_ = s.Repo.SaveCommit(p)
		}
	}
	c.Status = CommitActive
	_ = s.Repo.SaveCommit(c)

	depID, err := newID("sgd-")
	if err != nil {
		return Deployment{}, err
	}
	dep := Deployment{
		ID: depID, InstanceID: instanceID, AccountID: st.AccountID,
		CommitID: c.ID, Generation: c.Generation, Status: DeployActive,
		ActivatedAt: &now, CreatedAt: now,
	}
	_ = s.Repo.AddDeployment(dep)

	st.CurrentCommitID = c.ID
	st.CurrentGeneration = c.Generation
	// Stay ACTIVATING until the worker host finishes applying the commit.
	st.Lifecycle = LifeActivating
	st.Enabled = true
	if st.Mode == ModeDisabled {
		st.Mode = ModeMonitor
	}
	next := now.Add(time.Duration(st.IntervalSeconds) * time.Second)
	st.NextVerifyAt = &next
	st.UpdatedAt = now
	st.ErrorMessage = ""
	_ = s.Repo.SaveSettings(st)
	_ = s.Repo.AddAudit(AuditEvent{
		At: now, AccountID: st.AccountID, InstanceID: instanceID, Actor: actor,
		Action: "stateguard.activate", Result: "queued",
		Detail: fmt.Sprintf(`{"commit_id":%q,"generation":%d}`, c.ID, c.Generation),
	})
	return dep, nil
}

// RecordVerify updates integrity after a worker verify/capture reconcile.
func (s *Service) RecordVerify(instanceID, commitID string, driftCount int, detail string, errMsg string) error {
	st, err := s.Repo.GetSettings(instanceID)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	result := VerifyClean
	st.LastVerifyAt = &now
	next := now.Add(time.Duration(st.IntervalSeconds) * time.Second)
	st.NextVerifyAt = &next
	if errMsg != "" {
		result = VerifyError
		st.Lifecycle = LifeError
		st.ErrorMessage = errMsg
	} else if driftCount > 0 {
		result = VerifyDrift
		st.Lifecycle = LifeDriftDetected
		st.ErrorMessage = ""
	} else {
		st.Lifecycle = LifeProtected
		st.ErrorMessage = ""
	}
	st.UpdatedAt = now
	_ = s.Repo.SaveSettings(st)
	return s.Repo.AddVerification(Verification{
		InstanceID: instanceID, AccountID: st.AccountID, CommitID: commitID,
		Result: result, DriftCount: driftCount, Detail: detail, CreatedAt: now,
	})
}

// Heal starts recovery lifecycle (worker restores from active commit).
func (s *Service) Heal(instanceID, actor string) (StatusBundle, error) {
	st, err := s.Repo.GetSettings(instanceID)
	if err != nil {
		return StatusBundle{}, err
	}
	if st.CurrentCommitID == "" {
		return StatusBundle{}, fmt.Errorf("%w: no active commit to heal from", ErrNotReady)
	}
	if st.Mode != ModeAutoHeal && st.Mode != ModeStrict && st.Mode != ModeMonitor {
		return StatusBundle{}, fmt.Errorf("%w: enable auto-heal or strict mode", ErrInvalidState)
	}
	now := time.Now().UTC()
	st.Lifecycle = LifeRecovering
	st.UpdatedAt = now
	_ = s.Repo.SaveSettings(st)
	_ = s.Repo.AddAudit(AuditEvent{
		At: now, AccountID: st.AccountID, InstanceID: instanceID, Actor: actor,
		Action: "stateguard.heal", Result: "queued",
		Detail: fmt.Sprintf(`{"commit_id":%q}`, st.CurrentCommitID),
	})
	return s.Status(instanceID)
}

// Rollback activates a previous signed commit as a new generation.
func (s *Service) Rollback(instanceID, commitID, actor string) (Deployment, error) {
	st, err := s.Repo.GetSettings(instanceID)
	if err != nil {
		return Deployment{}, err
	}
	c, err := s.Repo.GetCommit(commitID)
	if err != nil {
		return Deployment{}, err
	}
	if c.InstanceID != instanceID {
		return Deployment{}, ErrDenied
	}
	now := time.Now().UTC()
	from := st.CurrentCommitID
	st.Lifecycle = LifeRollingBack
	st.UpdatedAt = now
	_ = s.Repo.SaveSettings(st)

	// clone as new generation pointing at same manifest
	newCID, err := newID("sgc-")
	if err != nil {
		return Deployment{}, err
	}
	msg := strings.TrimSpace(c.Message)
	if msg == "" {
		msg = "trusted state"
	}
	nc := Commit{
		ID: newCID, InstanceID: instanceID, AccountID: st.AccountID,
		ParentID: c.ID, Message: msg,
		Author: actor, ManifestHash: c.ManifestHash, Status: CommitSigned,
		Generation: st.CurrentGeneration + 1, SignatureKID: c.SignatureKID,
		SignedAt: &now, CreatedAt: now,
		Changes: append([]FileChange(nil), c.Changes...),
	}
	_ = s.Repo.AddCommit(nc)
	dep, err := s.Activate(instanceID, nc.ID, actor)
	if err != nil {
		return Deployment{}, err
	}
	_ = s.Repo.AddAudit(AuditEvent{
		At: now, AccountID: st.AccountID, InstanceID: instanceID, Actor: actor,
		Action: "stateguard.rollback", Result: "queued",
		Detail: fmt.Sprintf(`{"from":%q,"to":%q,"message":%q,"new_commit":%q}`, from, c.ID, msg, nc.ID),
	})
	return dep, nil
}

// Quarantine marks the VPS StateGuard as quarantined (compromise path).
func (s *Service) Quarantine(instanceID, actor, reason string) (StatusBundle, error) {
	st, err := s.Repo.GetSettings(instanceID)
	if err != nil {
		return StatusBundle{}, err
	}
	now := time.Now().UTC()
	st.Lifecycle = LifeQuarantined
	st.ErrorMessage = reason
	st.UpdatedAt = now
	_ = s.Repo.SaveSettings(st)
	_ = s.Repo.AddAudit(AuditEvent{
		At: now, AccountID: st.AccountID, InstanceID: instanceID, Actor: actor,
		Action: "stateguard.quarantine", Result: "ok", Detail: reason,
	})
	return s.Status(instanceID)
}

// DueForVerify returns enabled instances past next_verify_at.
func (s *Service) DueForVerify(now time.Time, limit int) ([]Settings, error) {
	return s.Repo.ListEnabledDue(now, limit)
}
