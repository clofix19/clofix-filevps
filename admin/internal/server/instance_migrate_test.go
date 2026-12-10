package server

import (
	"strings"
	"testing"
	"time"

	"github.com/clofix/filevps/admin/internal/store"
	"github.com/clofix/filevps/worker/pkg/proto"
	"github.com/clofix/filevps/worker/pkg/scheduler"
)

func migrationWorker(id string) store.Worker {
	return store.Worker{ID: id, Hostname: id, Status: "active", LastHeartbeat: time.Now(), Capacity: scheduler.Capacity{RAMTotal: 8 << 30, HostReserve: 512 << 20, MemAvailable: 6 << 30, SwapTotal: 8 << 30, SwapFree: 8 << 30, CPUCores: 4, DiskTotal: 100 << 30, DiskFree: 80 << 30}}
}

// fakeWorkers answers queued operations the way real workers would.
func fakeWorkers(t *testing.T, s *Server, m *store.MemoryStore, stop <-chan struct{}, seen map[string][]string) {
	for {
		select {
		case <-stop:
			return
		case <-time.After(5 * time.Millisecond):
		}
		for _, wid := range []string{"w-a", "w-b"} {
			ops, _ := m.TakeOps(wid)
			for _, op := range ops {
				seen[wid] = append(seen[wid], op.Action)
				switch op.Action {
				case proto.ActionStop:
					inst, _ := m.GetInstance(op.InstanceID)
					inst.State = proto.StateStopped
					m.SaveInstance(inst)
				case proto.ActionCreateBackup:
					s.usageMu.Lock()
					b := s.backups[op.BackupID]
					b.State = "READY"
					s.backups[op.BackupID] = b
					s.usageMu.Unlock()
				case proto.ActionExportBackup:
					s.completeVolumeFileResult(wid, proto.OpResult{OpID: op.ID, OK: true, BackupArtifact: []byte("tar")})
				case proto.ActionImportBackup:
					s.completeVolumeFileResult(wid, proto.OpResult{OpID: op.ID, OK: true})
				case proto.ActionCreate:
					if op.Spec == nil || op.Spec.BackupID == "" {
						t.Errorf("create must restore from the migration backup: %+v", op.Spec)
					}
					inst, _ := m.GetInstance(op.InstanceID)
					inst.State = proto.StateRunning
					m.SaveInstance(inst)
				}
			}
		}
	}
}

func TestMigrateRunningVPSToAnotherWorker(t *testing.T) {
	old := migrationPoll
	migrationPoll = 5 * time.Millisecond
	defer func() { migrationPoll = old }()
	s, m := newSrv(t)
	m.UpsertWorker(migrationWorker("w-a"))
	m.UpsertWorker(migrationWorker("w-b"))
	inst := store.Instance{ID: "vps-mig001", WorkerID: "w-a", State: proto.StateRunning, Spec: proto.InstanceSpec{RAMMB: 512, CPU: 1, DiskMB: 2048, Image: proto.ImageRef{Name: "ubuntu", Version: "24.04"}, SSHPort: 22005}}
	m.SaveInstance(inst)
	stop := make(chan struct{})
	defer close(stop)
	seen := map[string][]string{}
	go fakeWorkers(t, s, m, stop, seen)

	h := s.AdminHandler()
	if same := do(h, "POST", "/api/instances/vps-mig001/migrate", `{"worker_id":"w-a"}`, tok); same.Code != 400 {
		t.Fatal("same worker", same.Code)
	}
	got := do(h, "POST", "/api/instances/vps-mig001/migrate", `{"worker_id":"w-b"}`, tok)
	if got.Code != 202 {
		t.Fatal(got.Code, got.Body.String())
	}
	deadline := time.Now().Add(5 * time.Second)
	var view *vpsMigrationView
	for time.Now().Before(deadline) {
		if view = s.migrationView("vps-mig001"); view != nil && view.State != "RUNNING" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if view == nil || view.State != "SUCCEEDED" {
		t.Fatalf("migration: %+v", view)
	}
	moved, _ := m.GetInstance("vps-mig001")
	if moved.WorkerID != "w-b" || moved.State != proto.StateRunning || moved.Spec.SSHPort != 22005 {
		t.Fatalf("instance after move: %+v", moved)
	}
	time.Sleep(30 * time.Millisecond)
	if !strings.Contains(strings.Join(seen["w-a"], ","), proto.ActionDelete) {
		t.Fatalf("source copy must be deleted: %v", seen["w-a"])
	}
	if list := do(h, "GET", "/api/instances", "", tok); !strings.Contains(list.Body.String(), `"state":"SUCCEEDED"`) {
		t.Fatal("instance list shows migration result", list.Body.String())
	}
}

func TestMigrateRefusesMountedStorage(t *testing.T) {
	s, m := newSrv(t)
	m.UpsertWorker(migrationWorker("w-a"))
	m.UpsertWorker(migrationWorker("w-b"))
	m.SaveInstance(store.Instance{ID: "vps-mig002", WorkerID: "w-a", State: proto.StateStopped, Spec: proto.InstanceSpec{RAMMB: 512, CPU: 1, DiskMB: 1024, EFSMounts: []proto.StorageMount{{}}}})
	got := do(s.AdminHandler(), "POST", "/api/instances/vps-mig002/migrate", `{"worker_id":"w-b"}`, tok)
	if got.Code != 409 || !strings.Contains(got.Body.String(), "EFS") {
		t.Fatal(got.Code, got.Body.String())
	}
}
