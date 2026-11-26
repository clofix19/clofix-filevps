package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/clofix/filevps/admin/internal/objectstore"
	"github.com/clofix/filevps/admin/internal/stateguard"
	"github.com/clofix/filevps/worker/pkg/proto"
)

func (s *Server) ConfigureStateGuard(repo stateguard.Repository) {
	if repo == nil {
		repo = stateguard.NewMemory()
	}
	svc := stateguard.NewService(repo)
	s.StateGuard = svc
	dir := filepath.Join(s.dataDir(), "stateguard-keys")
	s.stateGuardSigner = stateguard.NewFileSigner(dir, repo)
}

func (s *Server) stateGuard() *stateguard.Service {
	if s.StateGuard == nil {
		s.ConfigureStateGuard(stateguard.NewMemory())
	}
	return s.StateGuard
}

func (s *Server) stateGuardSignerOrMemory() stateguard.Signer {
	if s.stateGuardSigner != nil {
		return s.stateGuardSigner
	}
	return stateguard.NewMemorySigner(s.stateGuard().Repo)
}

func (s *Server) dataDir() string {
	if s.S3 != nil {
		// objectstore store embeds data dir; fall back to env
	}
	if d := strings.TrimSpace(os.Getenv("CLOFIX_DATA_DIR")); d != "" {
		return d
	}
	return "/var/lib/clofix-controller"
}

func (s *Server) stateGuardRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/instances/{id}/stateguard", s.auth(s.getStateGuardStatus))
	mux.HandleFunc("GET /api/instances/{id}/stateguard/diff", s.auth(s.getStateGuardDiff))
	mux.HandleFunc("GET /api/instances/{id}/stateguard/history", s.auth(s.getStateGuardHistory))
	mux.HandleFunc("GET /api/instances/{id}/stateguard/audit", s.auth(s.getStateGuardAudit))
	mux.HandleFunc("POST /api/instances/{id}/stateguard/init", s.auth(s.initStateGuard))
	mux.HandleFunc("POST /api/instances/{id}/stateguard/capture", s.auth(s.captureStateGuard))
	mux.HandleFunc("POST /api/instances/{id}/stateguard/commit", s.auth(s.commitStateGuard))
	mux.HandleFunc("POST /api/instances/{id}/stateguard/push", s.auth(s.pushStateGuard))
	mux.HandleFunc("POST /api/instances/{id}/stateguard/activate", s.auth(s.activateStateGuard))
	mux.HandleFunc("POST /api/instances/{id}/stateguard/verify", s.auth(s.verifyStateGuard))
	mux.HandleFunc("POST /api/instances/{id}/stateguard/heal", s.auth(s.healStateGuard))
	mux.HandleFunc("POST /api/instances/{id}/stateguard/rollback", s.auth(s.rollbackStateGuard))
	mux.HandleFunc("POST /api/instances/{id}/stateguard/quarantine", s.auth(s.quarantineStateGuard))
	mux.HandleFunc("PUT /api/instances/{id}/stateguard/settings", s.auth(s.putStateGuardSettings))
}

func (s *Server) enrichStateGuardStatus(st stateguard.StatusBundle) stateguard.StatusBundle {
	if p, err := s.licensedPlan(); err == nil {
		lim := quotaLimit(p, "stateguard-storage")
		if lim > 0 {
			st.StorageLimit = lim << 30
		} else if lim < 0 {
			st.StorageLimit = -1
		}
	}
	return st
}

func (s *Server) getStateGuardStatus(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	if _, err := s.Store.GetInstance(id); err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	st, err := s.stateGuard().Status(id)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, 200, s.enrichStateGuardStatus(st))
}

func (s *Server) getStateGuardDiff(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	if _, err := s.Store.GetInstance(id); err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	d, err := s.stateGuard().Diff(id)
	if err == stateguard.ErrNotReady {
		fail(w, http.StatusConflict, "initialize StateGuard first")
		return
	}
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, 200, d)
}

func (s *Server) getStateGuardHistory(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	if _, err := s.Store.GetInstance(id); err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	items, err := s.stateGuard().History(id, 50)
	if err == stateguard.ErrNotFound {
		fail(w, http.StatusConflict, "initialize StateGuard first")
		return
	}
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"commits": items})
}

func (s *Server) getStateGuardAudit(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	if _, err := s.Store.GetInstance(id); err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	page := 1
	limit := stateguard.AuditPageSize
	if v := strings.TrimSpace(r.URL.Query().Get("page")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			page = n
		}
	}
	if v := strings.TrimSpace(r.URL.Query().Get("limit")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 100 {
			limit = n
		}
	}
	out, err := s.stateGuard().AuditPage(id, page, limit)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, 200, out)
}

func (s *Server) initStateGuard(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	p := principalFrom(r)
	if p.Role == "Read Only" {
		fail(w, http.StatusForbidden, "permission denied")
		return
	}
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	if !s.requireLiveWorker(w, inst.WorkerID) {
		return
	}
	if err := s.checkStateGuardFeature(); err != nil {
		fail(w, http.StatusForbidden, err.Error())
		return
	}
	actor := p.UserID
	if actor == "" {
		actor = "admin"
	}
	st, err := s.stateGuard().Init(id, inst.AccountID, inst.WorkerID, actor)
	if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	_ = s.Store.QueueOp(inst.WorkerID, proto.Operation{
		ID: id + "/" + proto.ActionStateGuardInit + "/" + randHex(4),
		Action: proto.ActionStateGuardInit, InstanceID: id, WorkerID: inst.WorkerID,
	})
	s.audit(r, "stateguard.init", id, "ok", nil)
	writeJSON(w, http.StatusAccepted, s.enrichStateGuardStatus(st))
}

func (s *Server) captureStateGuard(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	p := principalFrom(r)
	if p.Role == "Read Only" {
		fail(w, http.StatusForbidden, "permission denied")
		return
	}
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	st, err := s.stateGuard().Status(id)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	if st.Settings.Lifecycle == stateguard.LifeUninitialized {
		fail(w, http.StatusConflict, "initialize StateGuard first")
		return
	}
	if !s.requireLiveWorker(w, inst.WorkerID) {
		return
	}
	_ = s.stateGuard().BeginCapture(id, s.stateGuardActor(r))
	_ = s.Store.QueueOp(inst.WorkerID, proto.Operation{
		ID: id + "/" + proto.ActionStateGuardCapture + "/" + randHex(4),
		Action: proto.ActionStateGuardCapture, InstanceID: id, WorkerID: inst.WorkerID,
	})
	s.audit(r, "stateguard.capture", id, "queued", nil)
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "message": "capture queued on worker"})
}

func (s *Server) stateGuardActor(r *http.Request) string {
	p := principalFrom(r)
	if p.UserID != "" {
		return p.UserID
	}
	return "admin"
}

func (s *Server) requireStateGuardSession(instanceID string) (sessionID string, ok bool) {
	inst, err := s.Store.GetInstance(instanceID)
	if err != nil {
		return "", false
	}
	// Gate only when Secure SSH is enabled on the VPS (Phase 5).
	if s.SSHSecure == nil || !sshSecureEnabled(inst.Spec) {
		return "", true
	}
	active, err := s.sshSecure().Repo.ListSessions(instanceID, []string{"active"}, 5)
	if err != nil || len(active) == 0 {
		return "", false
	}
	return active[0].ID, true
}

func (s *Server) commitStateGuard(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	p := principalFrom(r)
	if p.Role == "Read Only" {
		fail(w, http.StatusForbidden, "permission denied")
		return
	}
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	var in struct {
		Message string   `json:"message"`
		Paths   []string `json:"paths"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in)
	sid, ok := s.requireStateGuardSession(id)
	if !ok {
		fail(w, http.StatusForbidden, "active Secure SSH session required for commit")
		return
	}
	c, err := s.stateGuard().Commit(stateguard.CommitRequest{
		InstanceID: id, Message: in.Message, Author: s.stateGuardActor(r), SessionID: sid, Paths: in.Paths,
	})
	if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	// Freeze host inventory under this commit id so rollback/activate can restore blobs.
	if inst.WorkerID != "" {
		_ = s.Store.QueueOp(inst.WorkerID, proto.Operation{
			ID: id + "/" + proto.ActionStateGuardActivate + "/" + randHex(4),
			Action: proto.ActionStateGuardActivate, InstanceID: id, WorkerID: inst.WorkerID,
			StateGuardCommitID: c.ID,
		})
	}
	// One recoverable S3 object per commit: {commitID}__{message-slug}.json
	if key, ok := s.uploadStateGuardSnapshot(c); ok {
		s.audit(r, "stateguard.commit", id, "ok", map[string]any{"commit_id": c.ID, "storage_key": key, "files": len(c.Changes)})
	} else {
		s.audit(r, "stateguard.commit", id, "ok", map[string]any{"commit_id": c.ID, "files": len(c.Changes)})
	}
	writeJSON(w, 200, c)
}

func (s *Server) pushStateGuard(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	p := principalFrom(r)
	if p.Role == "Read Only" {
		fail(w, http.StatusForbidden, "permission denied")
		return
	}
	if _, err := s.Store.GetInstance(id); err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	if _, ok := s.requireStateGuardSession(id); !ok {
		fail(w, http.StatusForbidden, "active Secure SSH session required for push")
		return
	}
	var in struct {
		CommitID string `json:"commit_id"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&in)
	if in.CommitID == "" {
		fail(w, http.StatusBadRequest, "commit_id required")
		return
	}
	c, err := s.stateGuard().Repo.GetCommit(in.CommitID)
	if err != nil {
		fail(w, http.StatusNotFound, "commit not found")
		return
	}
	payload, hash, err := stateguard.BuildSnapshotJSON(c)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	estBytes := int64(len(payload))
	if err := s.checkStateGuardStorage(estBytes); err != nil {
		fail(w, http.StatusForbidden, err.Error())
		return
	}
	storageKey := stateguard.ObjectKey(c.AccountID, id, c.ID, c.Message)
	if cfg, ok := s.stateGuardObjectConfig(); ok {
		if err := objectstore.PutReader(cfg, storageKey, "application/vnd.clofix.stateguard+json",
			bytes.NewReader(payload), estBytes, hash); err != nil {
			fail(w, http.StatusBadGateway, "objectstore upload failed: "+err.Error())
			return
		}
	}
	out, err := s.stateGuard().Push(id, in.CommitID, s.stateGuardActor(r), payload, storageKey, s.stateGuardSignerOrMemory())
	if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	s.audit(r, "stateguard.push", id, "ok", map[string]any{"commit_id": in.CommitID, "storage_key": storageKey})
	writeJSON(w, 200, out)
}

func (s *Server) activateStateGuard(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	p := principalFrom(r)
	if p.Role == "Read Only" {
		fail(w, http.StatusForbidden, "permission denied")
		return
	}
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	var in struct {
		CommitID string `json:"commit_id"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&in)
	if in.CommitID == "" {
		fail(w, http.StatusBadRequest, "commit_id required")
		return
	}
	dep, err := s.stateGuard().Activate(id, in.CommitID, s.stateGuardActor(r))
	if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	if inst.WorkerID != "" {
		_ = s.Store.QueueOp(inst.WorkerID, proto.Operation{
			ID: id + "/" + proto.ActionStateGuardActivate + "/" + randHex(4),
			Action: proto.ActionStateGuardActivate, InstanceID: id, WorkerID: inst.WorkerID,
			StateGuardCommitID: in.CommitID, StateGuardRestoreFrom: in.CommitID,
		})
	}
	s.audit(r, "stateguard.activate", id, "ok", map[string]any{"commit_id": in.CommitID})
	writeJSON(w, http.StatusAccepted, dep)
}

func (s *Server) verifyStateGuard(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	p := principalFrom(r)
	if p.Role == "Read Only" {
		fail(w, http.StatusForbidden, "permission denied")
		return
	}
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	if !s.requireLiveWorker(w, inst.WorkerID) {
		return
	}
	_ = s.stateGuard().BeginVerify(id, s.stateGuardActor(r))
	_ = s.Store.QueueOp(inst.WorkerID, proto.Operation{
		ID: id + "/" + proto.ActionStateGuardVerify + "/" + randHex(4),
		Action: proto.ActionStateGuardVerify, InstanceID: id, WorkerID: inst.WorkerID,
	})
	s.audit(r, "stateguard.verify", id, "queued", nil)
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "message": "verify queued"})
}

func (s *Server) healStateGuard(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	p := principalFrom(r)
	if p.Role == "Read Only" {
		fail(w, http.StatusForbidden, "permission denied")
		return
	}
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	st, err := s.stateGuard().Heal(id, s.stateGuardActor(r))
	if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	if inst.WorkerID != "" {
		_ = s.Store.QueueOp(inst.WorkerID, proto.Operation{
			ID: id + "/" + proto.ActionStateGuardHeal + "/" + randHex(4),
			Action: proto.ActionStateGuardHeal, InstanceID: id, WorkerID: inst.WorkerID,
		})
	}
	s.audit(r, "stateguard.heal", id, "queued", nil)
	writeJSON(w, http.StatusAccepted, st)
}

func (s *Server) rollbackStateGuard(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	p := principalFrom(r)
	if p.Role == "Read Only" {
		fail(w, http.StatusForbidden, "permission denied")
		return
	}
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	var in struct {
		CommitID string `json:"commit_id"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&in)
	if in.CommitID == "" {
		fail(w, http.StatusBadRequest, "commit_id required")
		return
	}
	dep, err := s.stateGuard().Rollback(id, in.CommitID, s.stateGuardActor(r))
	if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	if inst.WorkerID != "" {
		_ = s.Store.QueueOp(inst.WorkerID, proto.Operation{
			ID: id + "/" + proto.ActionStateGuardActivate + "/" + randHex(4),
			Action: proto.ActionStateGuardActivate, InstanceID: id, WorkerID: inst.WorkerID,
			StateGuardCommitID: dep.CommitID, StateGuardRestoreFrom: in.CommitID,
		})
	}
	s.audit(r, "stateguard.rollback", id, "ok", map[string]any{"commit_id": in.CommitID, "restore_from": in.CommitID})
	writeJSON(w, http.StatusAccepted, dep)
}

func (s *Server) quarantineStateGuard(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	p := principalFrom(r)
	if p.Role == "Read Only" {
		fail(w, http.StatusForbidden, "permission denied")
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&in)
	if in.Reason == "" {
		in.Reason = "manual quarantine"
	}
	st, err := s.stateGuard().Quarantine(id, s.stateGuardActor(r), in.Reason)
	if err != nil {
		fail(w, http.StatusConflict, err.Error())
		return
	}
	// revoke Secure SSH sessions on compromise path
	if s.SSHSecure != nil {
		if active, err := s.sshSecure().Repo.ListSessions(id, []string{"active"}, 50); err == nil {
			for _, sess := range active {
				_, _ = s.sshSecure().RevokeSession(sess.ID, s.stateGuardActor(r), "stateguard_quarantine")
			}
		}
	}
	s.audit(r, "stateguard.quarantine", id, "ok", nil)
	writeJSON(w, 200, st)
}

func (s *Server) putStateGuardSettings(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	p := principalFrom(r)
	if p.Role == "Read Only" {
		fail(w, http.StatusForbidden, "permission denied")
		return
	}
	if _, err := s.Store.GetInstance(id); err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	var in struct {
		Enabled         *bool   `json:"enabled"`
		Mode            *string `json:"mode"`
		IntervalSeconds *int    `json:"interval_seconds"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "invalid body")
		return
	}
	if in.Enabled != nil && *in.Enabled {
		if err := s.checkStateGuardFeature(); err != nil {
			fail(w, http.StatusForbidden, err.Error())
			return
		}
	}
	if in.Mode != nil && *in.Mode == stateguard.ModeStrict {
		inst, _ := s.Store.GetInstance(id)
		if inst.Spec.ProtectionMode != nil && !*inst.Spec.ProtectionMode {
			fail(w, http.StatusConflict, "strict mode requires Protection Mode ON")
			return
		}
	}
	st, err := s.stateGuard().UpdateSettings(id, s.stateGuardActor(r), in.Enabled, in.Mode, in.IntervalSeconds)
	if err == stateguard.ErrNotFound {
		fail(w, http.StatusConflict, "initialize StateGuard first")
		return
	}
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "stateguard.settings", id, "ok", nil)
	writeJSON(w, 200, s.enrichStateGuardStatus(st))
}

func (s *Server) completeStateGuardResult(workerID string, res proto.OpResult) {
	if res.StateGuard == nil {
		return
	}
	sg := res.StateGuard
	// Guest Host API may run before dashboard Init — ensure controller metadata exists.
	if st, err := s.stateGuard().Status(sg.InstanceID); err == nil && st.Settings.Lifecycle == stateguard.LifeUninitialized {
		if inst, err := s.Store.GetInstance(sg.InstanceID); err == nil {
			_, _ = s.stateGuard().Init(sg.InstanceID, inst.AccountID, workerID, "guest")
		}
	}
	switch sg.Action {
	case proto.ActionStateGuardInit:
		if !res.OK {
			_ = s.stateGuard().RecordWorkerCapture(sg.InstanceID, workerID, stateguard.DiffResult{
				InstanceID: sg.InstanceID, Changes: []stateguard.FileChange{},
			}, res.Error)
		}
		return
	case proto.ActionStateGuardVerify:
		commitID := ""
		if st, err := s.stateGuard().Status(sg.InstanceID); err == nil {
			commitID = st.Settings.CurrentCommitID
		}
		errMsg := ""
		if !res.OK {
			errMsg = res.Error
		}
		detail, _ := json.Marshal(map[string]any{"drift": sg.DriftCount, "files": len(sg.Changes)})
		_ = s.stateGuard().RecordVerify(sg.InstanceID, commitID, sg.DriftCount, string(detail), errMsg)
		if res.OK && sg.DriftCount > 0 {
			changes := make([]stateguard.FileChange, 0, len(sg.Changes))
			for _, c := range sg.Changes {
				changes = append(changes, stateguard.FileChange{
					Path: c.Path, Status: c.Status, OldHash: c.OldHash, NewHash: c.NewHash,
				})
			}
			_ = s.stateGuard().RecordWorkerCapture(sg.InstanceID, workerID, stateguard.DiffResult{
				InstanceID: sg.InstanceID, Changes: changes, Summary: "verify-drift",
			}, "")
			// auto-heal when mode allows
			if st, err := s.stateGuard().Status(sg.InstanceID); err == nil && (st.Settings.Mode == stateguard.ModeAutoHeal || st.Settings.Mode == stateguard.ModeStrict) {
				_, _ = s.stateGuard().Heal(sg.InstanceID, "scheduler")
				if inst, err := s.Store.GetInstance(sg.InstanceID); err == nil {
					_ = s.Store.QueueOp(inst.WorkerID, proto.Operation{
						ID: sg.InstanceID + "/" + proto.ActionStateGuardHeal + "/" + randHex(4),
						Action: proto.ActionStateGuardHeal, InstanceID: sg.InstanceID, WorkerID: inst.WorkerID,
					})
				}
			}
		}
		return
	case proto.ActionStateGuardHeal, proto.ActionStateGuardActivate:
		if !res.OK {
			_ = s.stateGuard().RecordVerify(sg.InstanceID, sg.CommitID, 0, "", res.Error)
			return
		}
		_ = s.stateGuard().RecordVerify(sg.InstanceID, sg.CommitID, 0, `{"result":"ok"}`, "")
		return
	}
	if !res.OK {
		_ = s.stateGuard().RecordWorkerCapture(sg.InstanceID, workerID, stateguard.DiffResult{
			InstanceID: sg.InstanceID, Changes: []stateguard.FileChange{},
		}, res.Error)
		return
	}
	changes := make([]stateguard.FileChange, 0, len(sg.Changes))
	for _, c := range sg.Changes {
		changes = append(changes, stateguard.FileChange{
			Path: c.Path, Status: c.Status, OldHash: c.OldHash, NewHash: c.NewHash,
		})
	}
	captured := sg.CapturedAt
	summary := strings.TrimSpace(sg.Action)
	reqMsg := strings.TrimSpace(sg.Message)
	if sg.Action == proto.ActionStateGuardRequestCommit && reqMsg != "" {
		summary = "request-commit: " + reqMsg
	}
	_ = s.stateGuard().RecordWorkerCapture(sg.InstanceID, workerID, stateguard.DiffResult{
		InstanceID: sg.InstanceID, Changes: changes, CapturedAt: &captured,
		Summary: summary, RequestedMessage: reqMsg,
	}, "")
	if sg.Action == proto.ActionStateGuardRequestCommit && reqMsg != "" {
		if st, err := s.stateGuard().Status(sg.InstanceID); err == nil {
			_ = s.stateGuard().Repo.AddAudit(stateguard.AuditEvent{
				At: time.Now().UTC(), AccountID: st.Settings.AccountID, InstanceID: sg.InstanceID,
				Actor: "guest", Action: "stateguard.request-commit", Result: "ok", WorkerID: workerID,
				Detail: `{"message":` + jsonString(reqMsg) + `}`,
			})
		}
	}
}

func jsonString(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		return `""`
	}
	return string(b)
}

func (s *Server) uploadStateGuardSnapshot(c stateguard.Commit) (storageKey string, ok bool) {
	cfg, have := s.stateGuardObjectConfig()
	if !have {
		return "", false
	}
	payload, hash, err := stateguard.BuildSnapshotJSON(c)
	if err != nil {
		return "", false
	}
	key := stateguard.ObjectKey(c.AccountID, c.InstanceID, c.ID, c.Message)
	if err := objectstore.PutReader(cfg, key, "application/vnd.clofix.stateguard+json",
		bytes.NewReader(payload), int64(len(payload)), hash); err != nil {
		return "", false
	}
	aid := "sga-" + hash[:16]
	_ = s.stateGuard().Repo.AddArtifact(stateguard.Artifact{
		ID: aid, InstanceID: c.InstanceID, AccountID: c.AccountID, CommitID: c.ID,
		ContentHash: hash, SizeBytes: int64(len(payload)),
		ContentType: "application/vnd.clofix.stateguard+json", StorageKey: key, CreatedAt: time.Now().UTC(),
	})
	return key, true
}

func (s *Server) stateGuardObjectConfig() (objectstore.Config, bool) {
	if s.S3 == nil {
		return objectstore.Config{}, false
	}
	items, err := s.S3.ListConnections()
	if err != nil || len(items) == 0 {
		return objectstore.Config{}, false
	}
	return items[0], true
}

func (s *Server) checkStateGuardFeature() error {
	p, err := s.licensedPlan()
	if err != nil {
		return nil // unlicensed controllers still allow init in labs; quota enforces on push
	}
	lim := quotaLimit(p, "stateguard-storage")
	if lim == 0 {
		return stateguard.ErrQuotaExceeded
	}
	return nil
}

func (s *Server) checkStateGuardStorage(delta int64) error {
	p, err := s.licensedPlan()
	if err != nil {
		return nil
	}
	lim := quotaLimit(p, "stateguard-storage")
	if lim < 0 {
		return nil
	}
	if lim == 0 {
		return stateguard.ErrQuotaExceeded
	}
	used, err := s.stateGuardStorageUsed()
	if err != nil {
		return err
	}
	capacity := lim << 30
	if used > capacity || delta > capacity-used {
		return stateguard.ErrQuotaExceeded
	}
	return nil
}

func (s *Server) stateGuardStorageUsed() (int64, error) {
	by, err := s.stateGuard().Repo.ListStorageByAccount()
	if err != nil {
		return 0, err
	}
	var sum int64
	for _, v := range by {
		sum += v
	}
	return sum, nil
}

// RunStateGuardScheduler periodically queues verify ops for enabled VPS (default 60m cadence via NextVerifyAt).
func (s *Server) RunStateGuardScheduler(ctx context.Context) {
	t := time.NewTicker(60 * time.Second)
	defer t.Stop()
	for {
		s.runStateGuardDue(time.Now().UTC())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) runStateGuardDue(now time.Time) {
	_, _ = s.stateGuard().Repo.DeleteAuditBefore(now.Add(-stateguard.AuditRetention))
	due, err := s.stateGuard().DueForVerify(now, 25)
	if err != nil {
		return
	}
	for _, st := range due {
		inst, err := s.Store.GetInstance(st.InstanceID)
		if err != nil || inst.WorkerID == "" {
			continue
		}
		_ = s.Store.QueueOp(inst.WorkerID, proto.Operation{
			ID: st.InstanceID + "/" + proto.ActionStateGuardVerify + "/" + randHex(4),
			Action: proto.ActionStateGuardVerify, InstanceID: st.InstanceID, WorkerID: inst.WorkerID,
		})
		next := now.Add(time.Duration(st.IntervalSeconds) * time.Second)
		st.NextVerifyAt = &next
		st.UpdatedAt = now
		_ = s.stateGuard().Repo.SaveSettings(st)
	}
}
