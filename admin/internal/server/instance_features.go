package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/clofix/filevps/admin/internal/store"
	"github.com/clofix/filevps/worker/pkg/proto"
)

const (
	maxInstanceTags = 50
	maxUserDataSize = 16 << 10
)

var tagKeyPattern = regexp.MustCompile(`^[A-Za-z0-9 _.:/=+\-@]{1,128}$`)

func normalizeTags(in map[string]string) (map[string]string, error) {
	if len(in) > maxInstanceTags {
		return nil, fmt.Errorf("at most %d tags per VPS", maxInstanceTags)
	}
	out := map[string]string{}
	for k, v := range in {
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if !tagKeyPattern.MatchString(k) {
			return nil, fmt.Errorf("tag key %q must be 1-128 letters, digits, spaces or _.:/=+-@", k)
		}
		if strings.HasPrefix(strings.ToLower(k), "clofix:") {
			return nil, fmt.Errorf("tag keys starting with clofix: are reserved")
		}
		if len(v) > 256 || strings.ContainsAny(v, "\x00\r\n") {
			return nil, fmt.Errorf("tag %q value must be at most 256 characters on one line", k)
		}
		out[k] = v
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// applyUserData validates first-boot user data. It needs a writable root, so
// an unset Protection Mode defaults to off and an explicit on is refused.
func applyUserData(sp *proto.InstanceSpec) error {
	if strings.TrimSpace(sp.UserData) == "" {
		sp.UserData = ""
		return nil
	}
	if len(sp.UserData) > maxUserDataSize {
		return fmt.Errorf("user data must be at most %d KiB", maxUserDataSize>>10)
	}
	if strings.ContainsRune(sp.UserData, 0) {
		return errors.New("user data must be text")
	}
	if sp.ProtectionMode != nil && *sp.ProtectionMode {
		return errors.New("user data needs Protection Mode off (the root filesystem is read-only while it is on)")
	}
	off := false
	sp.ProtectionMode = &off
	return nil
}

// tagFilter matches ?tag=key or ?tag=key=value.
func tagFilter(raw string) func(store.Instance) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	key, value, hasValue := strings.Cut(raw, "=")
	return func(i store.Instance) bool {
		v, ok := i.Spec.Tags[key]
		return ok && (!hasValue || v == value)
	}
}

func (s *Server) setInstanceTags(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct {
		Tags map[string]string `json:"tags"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "invalid json")
		return
	}
	tags, err := normalizeTags(in.Tags)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	s.placeMu.Lock()
	defer s.placeMu.Unlock()
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "instance not found")
		return
	}
	inst.Spec.Tags = tags
	if err := s.Store.SaveInstance(inst); err != nil {
		fail(w, http.StatusInternalServerError, "could not save tags")
		return
	}
	s.audit(r, "instance.tags", id, fmt.Sprintf("%d tags", len(tags)), nil)
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "tags": tags})
}

func (s *Server) listInstanceTagKeys(w http.ResponseWriter, r *http.Request) {
	instances, _ := s.Store.ListInstances()
	p := principalFrom(r)
	values := map[string]map[string]bool{}
	for _, inst := range instances {
		if p.Kind != "admin" && !s.canAccessAccount(p, inst.AccountID) {
			continue
		}
		for k, v := range inst.Spec.Tags {
			if values[k] == nil {
				values[k] = map[string]bool{}
			}
			values[k][v] = true
		}
	}
	out := []map[string]any{}
	for k, set := range values {
		vs := make([]string, 0, len(set))
		for v := range set {
			vs = append(vs, v)
		}
		sort.Strings(vs)
		out = append(out, map[string]any{"key": k, "values": vs})
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["key"].(string) < out[j]["key"].(string) })
	writeJSON(w, http.StatusOK, map[string]any{"tags": out})
}

func (s *Server) setStopProtection(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in); err != nil || in.Enabled == nil {
		fail(w, http.StatusBadRequest, "enabled must be true or false")
		return
	}
	id := r.PathValue("id")
	s.placeMu.Lock()
	defer s.placeMu.Unlock()
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "instance not found")
		return
	}
	inst.Spec.StopProtection = *in.Enabled
	if err := s.Store.SaveInstance(inst); err != nil {
		fail(w, http.StatusInternalServerError, "could not save stop protection")
		return
	}
	s.audit(r, "instance.stop_protection", id, fmt.Sprintf("enabled=%t", *in.Enabled), nil)
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "stop_protection": *in.Enabled})
}

// createInstanceAs runs the regular create handler so clones, templates and
// schedules get the same quota, placement and network checks as the UI.
func (s *Server) createInstanceAs(ctx context.Context, req createReq) (int, map[string]any) {
	raw, _ := json.Marshal(req)
	r := httptest.NewRequest(http.MethodPost, "/api/instances", bytes.NewReader(raw)).WithContext(ctx)
	rec := httptest.NewRecorder()
	s.createInstance(rec, r)
	out := map[string]any{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// detachedContext keeps the caller's identity for work that outlives the request.
func detachedContext(r *http.Request) context.Context {
	return context.WithValue(context.Background(), iamPrincipalContextKey{}, principalFrom(r))
}

// launchSpec is the reusable part of a VPS: what a clone or template copies.
func launchSpec(src proto.InstanceSpec) proto.InstanceSpec {
	sp := proto.InstanceSpec{
		Image: proto.ImageRef{Name: src.Image.Name, Version: src.Image.Version}, RAMMB: src.RAMMB, SwapMB: src.SwapMB, CPU: src.CPU, DiskMB: src.DiskMB,
		Pids: src.Pids, VPCID: src.VPCID, PublishSSH: src.PublishSSH, PublishHTTP: src.PublishHTTP, PublishHTTPS: src.PublishHTTPS,
		ProtectionMode: src.ProtectionMode, AllowVPCPeers: src.AllowVPCPeers, SSHSecureAccess: src.SSHSecureAccess,
		OWASPProtection: src.OWASPProtection, WAFErrorPages: src.WAFErrorPages, UserData: src.UserData,
		StopProtection: src.StopProtection, DeleteProtection: src.DeleteProtection,
	}
	if len(src.Tags) > 0 {
		sp.Tags = map[string]string{}
		for k, v := range src.Tags {
			sp.Tags[k] = v
		}
	}
	return sp
}

func cloneName(src store.Instance, requested string) string {
	if n := strings.TrimSpace(requested); n != "" {
		return n
	}
	base := dnsLabel(src.Spec.Hostname)
	if base == "" {
		base = src.ID
	}
	if len(base) > 56 {
		base = base[:56]
	}
	return base + "-clone"
}

type cloneJob struct {
	mu       sync.Mutex
	SourceID string    `json:"source_id"`
	CloneID  string    `json:"clone_id,omitempty"`
	Step     string    `json:"step"`
	State    string    `json:"state"` // RUNNING | SUCCEEDED | FAILED
	Error    string    `json:"error,omitempty"`
	Updated  time.Time `json:"updated"`
}

func (j *cloneJob) set(step string) {
	j.mu.Lock()
	j.Step, j.Updated = step, time.Now().UTC()
	j.mu.Unlock()
}

func (j *cloneJob) finish(state, errText string) {
	j.mu.Lock()
	j.State, j.Error, j.Updated = state, errText, time.Now().UTC()
	j.mu.Unlock()
}

func (j *cloneJob) view() map[string]any {
	j.mu.Lock()
	defer j.mu.Unlock()
	return map[string]any{"source_id": j.SourceID, "clone_id": j.CloneID, "step": j.Step, "state": j.State, "error": j.Error, "updated": j.Updated}
}

func (s *Server) cloneView(id string) map[string]any {
	v, ok := s.clones.Load(id)
	if !ok {
		return nil
	}
	j := v.(*cloneJob)
	view := j.view()
	if view["state"] != "RUNNING" && time.Since(view["updated"].(time.Time)) > time.Hour {
		s.clones.Delete(id)
		return nil
	}
	return view
}

func (s *Server) cloneInstance(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct {
		Name         string `json:"name"`
		WorkerID     string `json:"worker_id"`
		WithData     bool   `json:"with_data"`
		RootPassword string `json:"root_password"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&in)
	}
	src, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "instance not found")
		return
	}
	if src.State != proto.StateRunning && src.State != proto.StateStopped {
		fail(w, http.StatusConflict, "the VPS must be running or stopped to clone it")
		return
	}
	req := createReq{Spec: launchSpec(src.Spec), WorkerID: in.WorkerID, AuthMethod: "none", RootPassword: in.RootPassword}
	req.Spec.Hostname = cloneName(src, in.Name)
	if validSSHPublicKey(src.Spec.SSHAuthorizedKey) {
		req.AuthMethod, req.Spec.SSHAuthorizedKey = "key", src.Spec.SSHAuthorizedKey
		if src.Spec.PasswordAuth && validRootPassword(in.RootPassword) {
			req.AuthMethod = "both"
		}
	} else if src.Spec.PasswordAuth && validRootPassword(in.RootPassword) {
		req.AuthMethod = "pam"
	}
	if !in.WithData {
		code, out := s.createInstanceAs(r.Context(), req)
		if code == http.StatusCreated {
			s.copyFirewallPolicy(src.ID, out)
			s.audit(r, "instance.clone", id, "spec", nil)
		}
		writeJSON(w, code, out)
		return
	}
	if in.WorkerID != "" && in.WorkerID != src.WorkerID {
		fail(w, http.StatusBadRequest, "a clone with data starts on the same worker as the source; move it afterwards")
		return
	}
	if v := s.cloneView(id); v != nil && v["state"] == "RUNNING" {
		fail(w, http.StatusConflict, "this VPS is already being cloned")
		return
	}
	if s.migrating(id) {
		fail(w, http.StatusConflict, "the VPS is moving to another worker")
		return
	}
	if _, busy := s.automationBusy.LoadOrStore(id, true); busy {
		fail(w, http.StatusConflict, "a scheduled backup or clone of this VPS is running")
		return
	}
	job := &cloneJob{SourceID: id, Step: "queued", State: "RUNNING", Updated: time.Now().UTC()}
	s.clones.Store(id, job)
	s.audit(r, "instance.clone", id, "with data", nil)
	go func() {
		defer s.automationBusy.Delete(id)
		s.runDataClone(detachedContext(r), job, req, src.State == proto.StateRunning)
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"clone": job.view()})
}

func (s *Server) copyFirewallPolicy(sourceID string, created map[string]any) {
	inst, _ := created["instance"].(map[string]any)
	newID, _ := inst["id"].(string)
	if newID == "" || s.firewall == nil {
		return
	}
	if p := s.firewall.policy("instance", sourceID); p.Restrict || len(p.Rules) > 0 {
		_ = s.firewall.put("instance", newID, p)
	}
}

// snapshotInstance stops a VPS if needed, takes a backup and starts it again.
// It is shared by data clones and scheduled backups.
func (s *Server) snapshotInstance(ctx context.Context, id string, wasRunning bool, step func(string)) (string, error) {
	restart := func() {
		if wasRunning {
			if inst, e := s.Store.GetInstance(id); e == nil && inst.State == proto.StateStopped {
				_ = s.queueLifecycle(id, proto.ActionStart, proto.StateStarting)
			}
		}
	}
	if wasRunning {
		step("stopping VPS")
		if err := s.queueLifecycle(id, proto.ActionStop, proto.StateStopping); err != nil {
			return "", err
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
			restart()
			return "", fmt.Errorf("stop: %w", err)
		}
	}
	step("creating backup")
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		return "", errors.New("VPS disappeared")
	}
	backupID := "bkp-" + randHex(6)
	info := proto.BackupInfo{ID: backupID, InstanceID: id, WorkerID: inst.WorkerID, Created: time.Now().UTC(), RAMMB: inst.Spec.RAMMB, CPU: inst.Spec.CPU, SwapMB: proto.SwapLimitMB(inst.Spec), DiskMB: inst.Spec.DiskMB, Image: inst.Spec.Image.Name + ":" + inst.Spec.Image.Version, State: "CREATING"}
	s.usageMu.Lock()
	s.backups[backupID] = info
	s.usageMu.Unlock()
	if err := s.Store.QueueOp(inst.WorkerID, proto.Operation{ID: "backup/" + backupID + "/create/" + randHex(4), Action: proto.ActionCreateBackup, InstanceID: id, BackupID: backupID, WorkerID: inst.WorkerID}); err != nil {
		restart()
		return "", err
	}
	err = s.waitFor(ctx, migrationBackupTimeout, func() (bool, error) {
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
	})
	restart()
	if err != nil {
		return "", fmt.Errorf("backup: %w", err)
	}
	return backupID, nil
}

func (s *Server) queueBackupDelete(backupID string) {
	s.usageMu.Lock()
	b, ok := s.backups[backupID]
	if ok && b.State != "DELETING" {
		b.State = "DELETING"
		s.backups[backupID] = b
	}
	s.usageMu.Unlock()
	if ok {
		_ = s.Store.QueueOp(b.WorkerID, proto.Operation{ID: "backup/" + backupID + "/delete/" + randHex(4), Action: proto.ActionDeleteBackup, BackupID: backupID, WorkerID: b.WorkerID})
	}
}

func (s *Server) runDataClone(ctx context.Context, job *cloneJob, req createReq, wasRunning bool) {
	backupID, err := s.snapshotInstance(ctx, job.SourceID, wasRunning, job.set)
	if err != nil {
		job.finish("FAILED", err.Error())
		return
	}
	job.set("creating clone")
	req.BackupID = backupID
	code, out := s.createInstanceAs(ctx, req)
	if code != http.StatusCreated {
		msg, _ := out["error"].(string)
		job.finish("FAILED", fmt.Sprintf("create clone: %s (backup %s kept)", msg, backupID))
		return
	}
	s.copyFirewallPolicy(job.SourceID, out)
	inst, _ := out["instance"].(map[string]any)
	cloneID, _ := inst["id"].(string)
	job.mu.Lock()
	job.CloneID = cloneID
	job.mu.Unlock()
	job.set("starting clone")
	err = s.waitFor(ctx, migrationCreateTimeout, func() (bool, error) {
		c, err := s.Store.GetInstance(cloneID)
		if err != nil {
			return false, errors.New("clone disappeared")
		}
		if c.State == proto.StateFailed {
			return false, errors.New(c.Error)
		}
		return c.State == proto.StateRunning || c.State == proto.StateStopped, nil
	})
	if err != nil {
		job.finish("FAILED", "start clone: "+err.Error()+" (backup "+backupID+" kept)")
		return
	}
	s.queueBackupDelete(backupID)
	job.set("done")
	job.finish("SUCCEEDED", "")
}
