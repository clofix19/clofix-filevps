package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/clofix/filevps/worker/pkg/proto"
)

func (s *Server) listBackups(w http.ResponseWriter, r *http.Request) {
	s.usageMu.RLock()
	copied := make([]proto.BackupInfo, 0, len(s.backups))
	for _, b := range s.backups {
		copied = append(copied, b)
	}
	s.usageMu.RUnlock()
	p := principalFrom(r)
	items := make([]proto.BackupInfo, 0, len(copied))
	for _, b := range copied {
		inst, err := s.Store.GetInstance(b.InstanceID)
		if err != nil || (p.Kind != "admin" && !s.canAccessAccount(p, inst.AccountID)) {
			continue
		}
		items = append(items, b)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Created.After(items[j].Created) })
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) createBackup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	if inst.State != proto.StateStopped {
		fail(w, http.StatusConflict, "stop the VPS before creating a consistent backup")
		return
	}
	if e := s.checkStorage(inst.Spec.DiskMB<<20, false); e != nil {
		fail(w, 403, e.Error())
		return
	}
	wk, err := s.Store.GetWorker(inst.WorkerID)
	if err != nil || wk.Status != "active" {
		fail(w, http.StatusConflict, "the VPS worker must be active to create a backup")
		return
	}
	backupID := "bkp-" + randHex(6)
	info := proto.BackupInfo{ID: backupID, InstanceID: id, WorkerID: inst.WorkerID, Created: time.Now().UTC(), RAMMB: inst.Spec.RAMMB, CPU: inst.Spec.CPU, SwapMB: proto.SwapLimitMB(inst.Spec), DiskMB: inst.Spec.DiskMB, Image: inst.Spec.Image.Name + ":" + inst.Spec.Image.Version, State: "CREATING"}
	s.usageMu.Lock()
	s.backups[backupID] = info
	s.usageMu.Unlock()
	op := proto.Operation{ID: "backup/" + backupID + "/create/" + randHex(4), Action: proto.ActionCreateBackup, InstanceID: id, BackupID: backupID, WorkerID: inst.WorkerID}
	if err := s.Store.QueueOp(inst.WorkerID, op); err != nil {
		s.usageMu.Lock()
		delete(s.backups, backupID)
		s.usageMu.Unlock()
		fail(w, http.StatusInternalServerError, "could not queue VPS backup")
		return
	}
	s.audit(r, "backup.create", backupID, "queued", nil)
	writeJSON(w, http.StatusAccepted, map[string]any{"backup": info, "queued": true})
}

func (s *Server) deleteBackup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.usageMu.Lock()
	b, ok := s.backups[id]
	wasDeleting := ok && b.State == "DELETING"
	if ok && !wasDeleting {
		b.State = "DELETING"
		s.backups[id] = b
	}
	s.usageMu.Unlock()
	if !ok {
		fail(w, http.StatusNotFound, "backup not found")
		return
	}
	if wasDeleting {
		fail(w, http.StatusConflict, "backup deletion is already queued")
		return
	}
	wk, err := s.Store.GetWorker(b.WorkerID)
	if err != nil || wk.Status != "active" {
		fail(w, http.StatusConflict, "backup worker must be active to delete this backup")
		return
	}
	op := proto.Operation{ID: "backup/" + id + "/delete/" + randHex(4), Action: proto.ActionDeleteBackup, BackupID: id, WorkerID: b.WorkerID}
	if err := s.Store.QueueOp(b.WorkerID, op); err != nil {
		s.usageMu.Lock()
		b.State = "READY"
		s.backups[id] = b
		s.usageMu.Unlock()
		fail(w, http.StatusInternalServerError, "could not queue backup deletion")
		return
	}
	s.audit(r, "backup.delete", id, "queued", nil)
	writeJSON(w, http.StatusAccepted, map[string]any{"id": id, "queued": true})
}

func restoreImage(image string) (string, string) {
	name, version, ok := strings.Cut(image, ":")
	if !ok {
		return name, ""
	}
	return name, version
}

func (s *Server) migrateBackup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct {
		WorkerID string `json:"worker_id"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in) != nil || strings.TrimSpace(in.WorkerID) == "" {
		fail(w, 400, "target worker_id required")
		return
	}
	backup, code, err := s.moveBackup(r.Context(), id, in.WorkerID)
	if err != nil {
		fail(w, code, err.Error())
		return
	}
	if code == http.StatusNoContent {
		writeJSON(w, 200, map[string]any{"backup": backup, "note": "already on target worker"})
		return
	}
	s.audit(r, "backup.migrate", id, in.WorkerID, nil)
	writeJSON(w, 200, map[string]any{"backup": backup, "migrated": true})
}

// moveBackup copies a READY backup to another worker. It returns 204 when the
// backup is already there.
func (s *Server) moveBackup(ctx context.Context, id, workerID string) (proto.BackupInfo, int, error) {
	s.usageMu.Lock()
	backup, ok := s.backups[id]
	if ok && backup.State == "READY" {
		backup.State = "MIGRATING"
		s.backups[id] = backup
	}
	s.usageMu.Unlock()
	if !ok {
		return backup, 404, errors.New("backup not found")
	}
	if backup.State != "MIGRATING" {
		return backup, 409, errors.New("backup must be READY to migrate")
	}
	reset := func() {
		s.usageMu.Lock()
		backup.State = "READY"
		s.backups[id] = backup
		s.usageMu.Unlock()
	}
	if backup.WorkerID == workerID {
		reset()
		return backup, http.StatusNoContent, nil
	}
	src, err := s.Store.GetWorker(backup.WorkerID)
	dst, err2 := s.Store.GetWorker(workerID)
	if err != nil || err2 != nil || src.Status != "active" || dst.Status != "active" {
		reset()
		return backup, 409, errors.New("source and target workers must be active")
	}
	run := func(worker string, op proto.Operation, what string) (proto.OpResult, int, error) {
		ch := make(chan proto.OpResult, 1)
		s.volumeFileMu.Lock()
		s.volumeFileWait[op.ID] = volumeFileWaiter{workerID: worker, result: ch}
		s.volumeFileMu.Unlock()
		drop := func() {
			s.volumeFileMu.Lock()
			delete(s.volumeFileWait, op.ID)
			s.volumeFileMu.Unlock()
		}
		if err := s.Store.QueueOp(worker, op); err != nil {
			drop()
			return proto.OpResult{}, 500, errors.New("could not queue backup " + what)
		}
		select {
		case res := <-ch:
			return res, 0, nil
		case <-time.After(2 * time.Minute):
			drop()
			return proto.OpResult{}, 504, errors.New("backup " + what + " timed out")
		case <-ctx.Done():
			drop()
			return proto.OpResult{}, 408, errors.New("request cancelled")
		}
	}
	exported, code, err := run(backup.WorkerID, proto.Operation{ID: "backup/" + id + "/export/" + randHex(4), Action: proto.ActionExportBackup, BackupID: id}, "export")
	if err != nil {
		reset()
		return backup, code, err
	}
	if !exported.OK || len(exported.BackupArtifact) == 0 {
		reset()
		msg := exported.Error
		if msg == "" {
			msg = "worker returned empty backup artifact"
		}
		return backup, 502, errors.New(msg)
	}
	imported, code, err := run(workerID, proto.Operation{ID: "backup/" + id + "/import/" + randHex(4), Action: proto.ActionImportBackup, BackupID: id, BackupArtifact: exported.BackupArtifact}, "import")
	if err != nil {
		reset()
		return backup, code, err
	}
	if !imported.OK {
		reset()
		return backup, 502, errors.New(imported.Error)
	}
	s.usageMu.Lock()
	backup.WorkerID = workerID
	backup.State = "READY"
	s.backups[id] = backup
	s.usageMu.Unlock()
	return backup, 200, nil
}
