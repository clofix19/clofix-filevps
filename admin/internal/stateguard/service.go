package stateguard

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"
)

// Service is the controller-side StateGuard API.
type Service struct {
	Repo Repository
}

func NewService(repo Repository) *Service {
	if repo == nil {
		repo = NewMemory()
	}
	return &Service{Repo: repo}
}

func newID(prefix string) (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b), nil
}

// Init creates settings + repository metadata for a VPS (Phase 1).
// Worker path is recorded; actual bare git is created by the worker op.
func (s *Service) Init(instanceID, accountID, workerID, actor string) (StatusBundle, error) {
	if instanceID == "" {
		return StatusBundle{}, ErrDenied
	}
	now := time.Now().UTC()
	if existing, err := s.Repo.GetSettings(instanceID); err == nil {
		if existing.Lifecycle != LifeUninitialized && existing.Lifecycle != LifeDisabled {
			return s.Status(instanceID)
		}
	}

	settings := Settings{
		InstanceID:      instanceID,
		AccountID:       accountID,
		Enabled:         false,
		Mode:            ModeDisabled,
		Lifecycle:       LifeInitializing,
		IntervalSeconds: DefaultIntervalSeconds,
		WorkerID:        workerID,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := s.Repo.SaveSettings(settings); err != nil {
		return StatusBundle{}, err
	}

	repoID, err := newID("sgr-")
	if err != nil {
		return StatusBundle{}, err
	}
	localPath := fmt.Sprintf("instances/%s/stateguard/repo.git", instanceID)
	meta := RepositoryMeta{
		ID: repoID, InstanceID: instanceID, AccountID: accountID, WorkerID: workerID,
		LocalPath: localPath, RemoteRef: "refs/heads/main",
		InitializedAt: now, UpdatedAt: now,
	}
	if err := s.Repo.SaveRepository(meta); err != nil {
		return StatusBundle{}, err
	}

	settings.Lifecycle = LifeReady
	settings.UpdatedAt = now
	_ = s.Repo.SaveSettings(settings)
	_ = s.Repo.SavePendingDiff(instanceID, DiffResult{InstanceID: instanceID, Changes: []FileChange{}})
	_ = s.Repo.AddAudit(AuditEvent{
		At: now, AccountID: accountID, InstanceID: instanceID, Actor: actor,
		Action: "stateguard.init", Result: "ok", WorkerID: workerID,
		Detail: `{"local_path":"` + localPath + `"}`,
	})
	return s.Status(instanceID)
}

func isBusyLifecycle(life string) bool {
	switch life {
	case LifeInitializing, LifeCapturing, LifeCommitting, LifePushing, LifeValidating,
		LifeActivating, LifeVerifying, LifeRecovering, LifeRollingBack:
		return true
	default:
		return false
	}
}

func lifeAfterBusy(st Settings) string {
	if st.CurrentCommitID != "" {
		return LifeProtected
	}
	return LifeReady
}

// reconcileStuckLifecycle clears CAPTURING/ACTIVATING/… when the worker result was lost
// (e.g. worker restart) so Overview does not sit on a busy state forever.
func (s *Service) reconcileStuckLifecycle(st *Settings) {
	if st == nil || !isBusyLifecycle(st.Lifecycle) {
		return
	}
	now := time.Now().UTC()
	age := now.Sub(st.UpdatedAt)
	const stuckAfter = 45 * time.Second
	finished := false
	switch st.Lifecycle {
	case LifeCapturing:
		// Capture result must land at/after the CAPTURING stamp (not a prior capture).
		if st.LastCaptureAt != nil && !st.LastCaptureAt.Before(st.UpdatedAt) {
			st.Lifecycle = lifeAfterBusy(*st)
			finished = true
		} else if age >= stuckAfter {
			st.Lifecycle = lifeAfterBusy(*st)
			finished = true
		}
	case LifeActivating, LifeRollingBack, LifeRecovering:
		// Host activate/heal/rollback reports via RecordVerify — must be at/after busy stamp.
		if st.LastVerifyAt != nil && !st.LastVerifyAt.Before(st.UpdatedAt) {
			st.Lifecycle = LifeProtected
			finished = true
		} else if age >= stuckAfter {
			st.Lifecycle = lifeAfterBusy(*st)
			finished = true
		}
	case LifeVerifying:
		if st.LastVerifyAt != nil && !st.LastVerifyAt.Before(st.UpdatedAt) {
			st.Lifecycle = lifeAfterBusy(*st)
			finished = true
		} else if age >= stuckAfter {
			st.Lifecycle = lifeAfterBusy(*st)
			finished = true
		}
	case LifeCommitting, LifePushing, LifeValidating:
		if age >= stuckAfter {
			if st.CurrentCommitID != "" {
				st.Lifecycle = LifeProtected
			} else {
				st.Lifecycle = LifePendingApprove
			}
			finished = true
		}
	case LifeInitializing:
		if age >= stuckAfter {
			st.Lifecycle = LifeReady
			finished = true
		}
	}
	if !finished {
		return
	}
	st.UpdatedAt = now
	st.ErrorMessage = ""
	_ = s.Repo.SaveSettings(*st)
}

// Status returns Overview payload.
func (s *Service) Status(instanceID string) (StatusBundle, error) {
	settings, err := s.Repo.GetSettings(instanceID)
	if err == ErrNotFound {
		return StatusBundle{
			Settings: Settings{
				InstanceID: instanceID, Mode: ModeDisabled, Lifecycle: LifeUninitialized,
				IntervalSeconds: DefaultIntervalSeconds,
			},
			PendingDiff: DiffResult{InstanceID: instanceID, Changes: []FileChange{}},
			Integrity:   "unknown",
		}, nil
	}
	if err != nil {
		return StatusBundle{}, err
	}
	s.reconcileStuckLifecycle(&settings)
	var repo *RepositoryMeta
	if r, err := s.Repo.GetRepository(instanceID); err == nil {
		repo = &r
	}
	diff, _ := s.Repo.GetPendingDiff(instanceID)
	integrity := "unknown"
	if settings.Lifecycle == LifeProtected {
		if settings.LastVerifyAt != nil {
			integrity = "clean"
		} else {
			integrity = "trusted"
		}
	}
	if settings.Lifecycle == LifeDriftDetected {
		integrity = "drift"
	}
	if settings.Lifecycle == LifePendingApprove {
		integrity = "pending"
	}
	if settings.Lifecycle == LifeError || settings.Lifecycle == LifeQuarantined {
		integrity = "error"
	}
	var cur *Commit
	if settings.CurrentCommitID != "" {
		if c, err := s.Repo.GetCommit(settings.CurrentCommitID); err == nil {
			cur = &c
		}
	}
	return StatusBundle{
		Settings: settings, Repository: repo, PendingDiff: diff,
		Integrity: integrity, StorageUsed: settings.StorageBytes, CurrentCommit: cur,
	}, nil
}

// Diff returns cached pending changes (worker refresh populates this in later phases).
func (s *Service) Diff(instanceID string) (DiffResult, error) {
	if _, err := s.Repo.GetSettings(instanceID); err == ErrNotFound {
		return DiffResult{}, ErrNotReady
	} else if err != nil {
		return DiffResult{}, err
	}
	return s.Repo.GetPendingDiff(instanceID)
}

// UpdateSettings patches mode/interval/enabled with lifecycle rules (Phase 1: enable stays false until Phase 3).
func (s *Service) UpdateSettings(instanceID, actor string, enabled *bool, mode *string, intervalSeconds *int) (StatusBundle, error) {
	st, err := s.Repo.GetSettings(instanceID)
	if err != nil {
		return StatusBundle{}, err
	}
	now := time.Now().UTC()
	if enabled != nil {
		st.Enabled = *enabled
		if !*enabled {
			st.Mode = ModeDisabled
			st.Lifecycle = LifeDisabled
		} else if st.Lifecycle == LifeDisabled || st.Lifecycle == LifeUninitialized {
			st.Lifecycle = LifeReady
			if st.Mode == ModeDisabled {
				st.Mode = ModeMonitor
			}
		}
	}
	if mode != nil && *mode != "" {
		switch *mode {
		case ModeDisabled, ModeMonitor, ModeAutoHeal, ModeStrict:
			st.Mode = *mode
		default:
			return StatusBundle{}, ErrInvalidState
		}
		if st.Mode == ModeDisabled {
			st.Enabled = false
			st.Lifecycle = LifeDisabled
		}
	}
	if intervalSeconds != nil && *intervalSeconds > 0 {
		st.IntervalSeconds = *intervalSeconds
	}
	st.UpdatedAt = now
	if err := s.Repo.SaveSettings(st); err != nil {
		return StatusBundle{}, err
	}
	_ = s.Repo.AddAudit(AuditEvent{
		At: now, AccountID: st.AccountID, InstanceID: instanceID, Actor: actor,
		Action: "stateguard.settings", Result: "ok",
		Detail: fmt.Sprintf(`{"enabled":%v,"mode":%q,"interval":%d}`, st.Enabled, st.Mode, st.IntervalSeconds),
	})
	return s.Status(instanceID)
}

// BeginCapture marks the VPS as CAPTURING while a worker capture is queued.
func (s *Service) BeginCapture(instanceID, actor string) error {
	st, err := s.Repo.GetSettings(instanceID)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	st.Lifecycle = LifeCapturing
	st.UpdatedAt = now
	st.ErrorMessage = ""
	if err := s.Repo.SaveSettings(st); err != nil {
		return err
	}
	_ = s.Repo.AddAudit(AuditEvent{
		At: now, AccountID: st.AccountID, InstanceID: instanceID, Actor: actor,
		Action: "stateguard.capture", Result: "queued",
	})
	return nil
}

// BeginVerify marks the VPS as VERIFYING while a worker verify is queued.
func (s *Service) BeginVerify(instanceID, actor string) error {
	st, err := s.Repo.GetSettings(instanceID)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	st.Lifecycle = LifeVerifying
	st.UpdatedAt = now
	st.ErrorMessage = ""
	if err := s.Repo.SaveSettings(st); err != nil {
		return err
	}
	_ = s.Repo.AddAudit(AuditEvent{
		At: now, AccountID: st.AccountID, InstanceID: instanceID, Actor: actor,
		Action: "stateguard.verify", Result: "queued",
	})
	return nil
}

// RecordWorkerCapture updates settings after a worker capture job (Phase 1 hook).
func (s *Service) RecordWorkerCapture(instanceID, workerID string, diff DiffResult, errMsg string) error {
	st, err := s.Repo.GetSettings(instanceID)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	st.WorkerID = workerID
	st.LastCaptureAt = &now
	st.UpdatedAt = now
	if errMsg != "" {
		st.Lifecycle = LifeError
		st.ErrorMessage = errMsg
	} else {
		st.ErrorMessage = ""
		// Always leave CAPTURING once the worker reports — even if another op briefly
		// overwrote lifecycle, a successful capture means we are no longer capturing.
		switch st.Lifecycle {
		case LifeCapturing, LifeInitializing, LifeReady, LifePendingApprove:
			st.Lifecycle = lifeAfterBusy(st)
		}
	}
	if err := s.Repo.SaveSettings(st); err != nil {
		return err
	}
	diff.InstanceID = instanceID
	diff.CapturedAt = &now
	// Keep a prior guest request-commit note unless this capture sets a new one.
	if diff.RequestedMessage == "" {
		if prev, err := s.Repo.GetPendingDiff(instanceID); err == nil && prev.RequestedMessage != "" {
			diff.RequestedMessage = prev.RequestedMessage
		}
	}
	return s.Repo.SavePendingDiff(instanceID, diff)
}
