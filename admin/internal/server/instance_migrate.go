package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/clofix/filevps/admin/internal/store"
	"github.com/clofix/filevps/worker/pkg/proto"
	"github.com/clofix/filevps/worker/pkg/scheduler"
)

// A cold migration: stop, back up, copy the backup, recreate the same VPS ID on
// the target, then delete the source copy. Until the switch the VPS stays on
// the source worker and is started again if it was running.
type vpsMigration struct {
	mu         sync.Mutex
	InstanceID string    `json:"instance_id"`
	From       string    `json:"from_worker"`
	To         string    `json:"to_worker"`
	Step       string    `json:"step"`
	State      string    `json:"state"` // RUNNING | SUCCEEDED | FAILED
	Error      string    `json:"error,omitempty"`
	BackupID   string    `json:"backup_id,omitempty"`
	Started    time.Time `json:"started"`
	Updated    time.Time `json:"updated"`
}

type vpsMigrationView struct {
	InstanceID string    `json:"instance_id"`
	From       string    `json:"from_worker"`
	To         string    `json:"to_worker"`
	Step       string    `json:"step"`
	State      string    `json:"state"`
	Error      string    `json:"error,omitempty"`
	BackupID   string    `json:"backup_id,omitempty"`
	Started    time.Time `json:"started"`
	Updated    time.Time `json:"updated"`
}

func (m *vpsMigration) set(step string) {
	m.mu.Lock()
	m.Step, m.Updated = step, time.Now().UTC()
	m.mu.Unlock()
}

func (m *vpsMigration) finish(state, errText string) {
	m.mu.Lock()
	m.State, m.Error, m.Updated = state, errText, time.Now().UTC()
	m.mu.Unlock()
}

func (m *vpsMigration) view() *vpsMigrationView {
	m.mu.Lock()
	defer m.mu.Unlock()
	return &vpsMigrationView{InstanceID: m.InstanceID, From: m.From, To: m.To, Step: m.Step, State: m.State, Error: m.Error, BackupID: m.BackupID, Started: m.Started, Updated: m.Updated}
}

// Finished migrations stay visible for an hour so the UI can show the result.
func (s *Server) migrationView(id string) *vpsMigrationView {
	v, ok := s.migrations.Load(id)
	if !ok {
		return nil
	}
	m := v.(*vpsMigration).view()
	if m.State != "RUNNING" && time.Since(m.Updated) > time.Hour {
		s.migrations.Delete(id)
		return nil
	}
	return m
}

func (s *Server) migrating(id string) bool {
	m := s.migrationView(id)
	return m != nil && m.State == "RUNNING"
}

var (
	migrationPoll          = 2 * time.Second
	migrationStopTimeout   = 5 * time.Minute
	migrationBackupTimeout = 30 * time.Minute
	migrationCreateTimeout = 15 * time.Minute
)

func migrationBlockers(inst store.Instance, volumes []store.Volume) error {
	for _, v := range volumes {
		if v.InstanceID == inst.ID {
			return errors.New("detach persistent volumes first; volumes stay on their worker")
		}
	}
	if len(inst.Spec.EFSMounts) > 0 {
		return errors.New("detach EFS shares first, then attach them again after the move")
	}
	if inst.Spec.S3MountPath != "" || len(inst.Spec.StorageMounts) > 0 {
		return errors.New("remove the S3 mount first, then mount it again after the move")
	}
	return nil
}

func (s *Server) migrateInstance(w http.ResponseWriter, r *http.Request) {
	if principalFrom(r).Kind != "admin" {
		fail(w, http.StatusForbidden, "only platform admins can move a VPS between workers")
		return
	}
	id := r.PathValue("id")
	var in struct {
		WorkerID string `json:"worker_id"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in) != nil || strings.TrimSpace(in.WorkerID) == "" {
		fail(w, 400, "target worker_id required")
		return
	}
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, 404, "VPS not found")
		return
	}
	if s.migrating(id) {
		fail(w, 409, "this VPS is already moving")
		return
	}
	if inst.WorkerID == in.WorkerID {
		fail(w, 400, "the VPS is already on that worker")
		return
	}
	if inst.State != proto.StateRunning && inst.State != proto.StateStopped {
		fail(w, 409, "the VPS must be running or stopped to move it")
		return
	}
	volumes, _ := s.Store.ListVolumes()
	if err := migrationBlockers(inst, volumes); err != nil {
		fail(w, 409, err.Error())
		return
	}
	src, err := s.Store.GetWorker(inst.WorkerID)
	if err != nil || src.Status != "active" {
		fail(w, 409, "the current worker must be active to copy the VPS")
		return
	}
	if err := s.checkMigrationTarget(inst, in.WorkerID); err != nil {
		fail(w, 409, err.Error())
		return
	}
	now := time.Now().UTC()
	m := &vpsMigration{InstanceID: id, From: inst.WorkerID, To: in.WorkerID, Step: "queued", State: "RUNNING", Started: now, Updated: now}
	s.migrations.Store(id, m)
	s.audit(r, "instance.migrate", id, inst.WorkerID+" -> "+in.WorkerID, nil)
	go s.runMigration(context.Background(), m, inst.State == proto.StateRunning)
	writeJSON(w, 202, map[string]any{"migration": m.view()})
}

func (s *Server) getInstanceMigration(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	inst, err := s.Store.GetInstance(id)
	p := principalFrom(r)
	if err != nil || (p.Kind != "admin" && !s.canAccessAccount(p, inst.AccountID)) {
		fail(w, 404, "VPS not found")
		return
	}
	writeJSON(w, 200, map[string]any{"migration": s.migrationView(id)})
}

func (s *Server) checkMigrationTarget(inst store.Instance, workerID string) error {
	wk, err := s.Store.GetWorker(workerID)
	if err != nil || wk.Status != "active" {
		return errors.New("target worker must be active")
	}
	_, err = scheduler.Place([]scheduler.Candidate{{ID: wk.ID, Active: true, LastHeartbeat: wk.LastHeartbeat, Capacity: wk.Capacity}}, migrationRequest(inst), s.Sched, time.Now())
	if err != nil {
		return errors.New("target worker does not have room for this VPS: " + err.Error())
	}
	return nil
}

func migrationRequest(inst store.Instance) scheduler.Request {
	sp := inst.Spec
	return scheduler.Request{RAM: uint64(sp.RAMMB) << 20, Swap: uint64(proto.SwapLimitMB(sp)) << 20, Disk: uint64(sp.DiskMB) << 20, CPU: sp.CPU}
}

func (s *Server) waitFor(ctx context.Context, timeout time.Duration, done func() (bool, error)) error {
	deadline := time.Now().Add(timeout)
	for {
		ok, err := done()
		if err != nil || ok {
			return err
		}
		if time.Now().After(deadline) {
			return errors.New("timed out")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(migrationPoll):
		}
	}
}

func (s *Server) queueLifecycle(id, action, pending string) error {
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		return err
	}
	prev := inst.State
	inst.State = pending
	if err := s.Store.SaveInstance(inst); err != nil {
		return err
	}
	s.noteLifecyclePending(id, pending)
	if err := s.Store.QueueOp(inst.WorkerID, proto.Operation{ID: id + "/" + action + "/" + randHex(4), Action: action, InstanceID: id}); err != nil {
		inst.State = prev
		_ = s.Store.SaveInstance(inst)
		s.clearLifecyclePending(id)
		return err
	}
	return nil
}

func (s *Server) runMigration(ctx context.Context, m *vpsMigration, wasRunning bool) {
	id := m.InstanceID
	fail := func(step string, err error) {
		if wasRunning {
			if inst, e := s.Store.GetInstance(id); e == nil && inst.WorkerID == m.From && inst.State == proto.StateStopped {
				_ = s.queueLifecycle(id, proto.ActionStart, proto.StateStarting)
			}
		}
		m.finish("FAILED", step+": "+err.Error())
	}

	if wasRunning {
		m.set("stopping VPS")
		if err := s.queueLifecycle(id, proto.ActionStop, proto.StateStopping); err != nil {
			fail("stop", err)
			return
		}
		if err := s.waitFor(ctx, migrationStopTimeout, func() (bool, error) {
			inst, err := s.Store.GetInstance(id)
			if err != nil {
				return false, errors.New("VPS disappeared")
			}
			if inst.State == proto.StateFailed {
				return false, errors.New(inst.Error)
			}
			return inst.State == proto.StateStopped, nil
		}); err != nil {
			fail("stop", err)
			return
		}
	}

	m.set("creating backup")
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail("backup", errors.New("VPS disappeared"))
		return
	}
	backupID := "bkp-" + randHex(6)
	m.mu.Lock()
	m.BackupID = backupID
	m.mu.Unlock()
	info := proto.BackupInfo{ID: backupID, InstanceID: id, WorkerID: inst.WorkerID, Created: time.Now().UTC(), RAMMB: inst.Spec.RAMMB, CPU: inst.Spec.CPU, SwapMB: proto.SwapLimitMB(inst.Spec), DiskMB: inst.Spec.DiskMB, Image: inst.Spec.Image.Name + ":" + inst.Spec.Image.Version, State: "CREATING"}
	s.usageMu.Lock()
	s.backups[backupID] = info
	s.usageMu.Unlock()
	if err := s.Store.QueueOp(inst.WorkerID, proto.Operation{ID: "backup/" + backupID + "/create/" + randHex(4), Action: proto.ActionCreateBackup, InstanceID: id, BackupID: backupID, WorkerID: inst.WorkerID}); err != nil {
		fail("backup", err)
		return
	}
	if err := s.waitFor(ctx, migrationBackupTimeout, func() (bool, error) {
		s.usageMu.RLock()
		b, ok := s.backups[backupID]
		s.usageMu.RUnlock()
		if !ok {
			return false, errors.New("backup was removed")
		}
		if b.State == "FAILED" {
			return false, errors.New(b.Error)
		}
		return b.State == "READY", nil
	}); err != nil {
		fail("backup", err)
		return
	}

	m.set("copying to " + m.To)
	if _, _, err := s.moveBackup(ctx, backupID, m.To); err != nil {
		fail("copy", err)
		return
	}

	m.set("starting on " + m.To)
	s.placeMu.Lock()
	inst, err = s.Store.GetInstance(id)
	if err == nil && inst.WorkerID != m.From {
		err = errors.New("VPS was changed during the move")
	}
	if err == nil {
		err = s.checkMigrationTarget(inst, m.To)
	}
	if err != nil {
		s.placeMu.Unlock()
		fail("switch", err)
		return
	}
	spec := inst.Spec
	spec.BackupID = backupID
	inst.WorkerID, inst.State, inst.Error, inst.PlacementMethod = m.To, proto.StateProvisioning, "", "migrated"
	if err := s.Store.SaveInstance(inst); err != nil {
		s.placeMu.Unlock()
		fail("switch", err)
		return
	}
	if wk, e := s.Store.GetWorker(m.To); e == nil {
		req := migrationRequest(inst)
		wk.Capacity.RAMCommitted += req.RAM
		wk.Capacity.SwapCommitted += req.Swap
		wk.Capacity.DiskCommitted += req.Disk
		wk.Capacity.CPUAllocated += req.CPU
		_ = s.Store.UpsertWorker(wk)
	}
	createErr := s.Store.QueueOp(m.To, proto.Operation{ID: id + "/create/" + randHex(4), Action: proto.ActionCreate, InstanceID: id, Spec: &spec})
	s.placeMu.Unlock()
	if createErr != nil {
		inst.WorkerID, inst.State = m.From, proto.StateStopped
		_ = s.Store.SaveInstance(inst)
		fail("switch", createErr)
		return
	}
	// Results and heartbeats from the old worker are ignored now that the
	// record points at the target, so this delete cannot remove the VPS record.
	_ = s.Store.QueueOp(m.From, proto.Operation{ID: id + "/" + proto.ActionDelete + "/" + randHex(4), Action: proto.ActionDelete, InstanceID: id})
	_ = s.Store.QueueOp(m.From, proto.Operation{ID: "backup/" + backupID + "/delete/" + randHex(4), Action: proto.ActionDeleteBackup, BackupID: backupID, WorkerID: m.From})

	if err := s.waitFor(ctx, migrationCreateTimeout, func() (bool, error) {
		inst, err := s.Store.GetInstance(id)
		if err != nil {
			return false, errors.New("VPS disappeared")
		}
		if inst.State == proto.StateFailed {
			return false, errors.New(inst.Error)
		}
		return inst.State == proto.StateRunning || inst.State == proto.StateStopped, nil
	}); err != nil {
		// The source copy is already gone; the backup on the target lets an admin retry.
		m.finish("FAILED", "start on "+m.To+": "+err.Error()+" (use Retry; backup "+backupID+" is on the new worker)")
		return
	}
	if inst, err := s.Store.GetInstance(id); err == nil && !wasRunning && inst.State == proto.StateRunning {
		_ = s.queueLifecycle(id, proto.ActionStop, proto.StateStopping)
	}
	m.set("done")
	m.finish("SUCCEEDED", "")
}
