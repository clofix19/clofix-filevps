package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/clofix/filevps/admin/internal/store"
	"github.com/clofix/filevps/worker/pkg/proto"
)

// Launch templates, scheduled actions and alarms for FileVPS.

type launchTemplate struct {
	ID          string             `json:"id"`
	AccountID   string             `json:"account_id,omitempty"`
	Name        string             `json:"name"`
	Description string             `json:"description,omitempty"`
	Spec        proto.InstanceSpec `json:"spec"`
	WorkerID    string             `json:"worker_id,omitempty"`
	AuthMethod  string             `json:"auth_method,omitempty"`
	SSHKeyID    string             `json:"ssh_key_id,omitempty"`
	Created     time.Time          `json:"created"`
	Updated     time.Time          `json:"updated"`
}

type vpsSchedule struct {
	ID         string    `json:"id"`
	AccountID  string    `json:"account_id,omitempty"`
	InstanceID string    `json:"instance_id"`
	Action     string    `json:"action"` // start | stop | restart | backup
	Cron       string    `json:"cron"`   // 5-field, UTC
	Retain     int       `json:"retain,omitempty"`
	Enabled    bool      `json:"enabled"`
	Backups    []string  `json:"backups,omitempty"`
	LastMinute string    `json:"last_minute,omitempty"`
	LastRun    time.Time `json:"last_run,omitempty"`
	LastResult string    `json:"last_result,omitempty"`
	Created    time.Time `json:"created"`
}

type vpsAlarm struct {
	ID          string    `json:"id"`
	AccountID   string    `json:"account_id,omitempty"`
	InstanceID  string    `json:"instance_id"`
	Name        string    `json:"name"`
	Metric      string    `json:"metric"` // cpu | ram | disk (percent) · net_in | net_out (MB/s)
	Op          string    `json:"op"`     // > | <
	Threshold   float64   `json:"threshold"`
	Minutes     int       `json:"minutes"`
	ChannelIDs  []string  `json:"channel_ids,omitempty"`
	Action      string    `json:"action,omitempty"` // none | stop | restart
	Enabled     bool      `json:"enabled"`
	State       string    `json:"state"` // OK | ALARM | INSUFFICIENT_DATA
	Value       float64   `json:"value"`
	BreachSince time.Time `json:"breach_since,omitempty"`
	Changed     time.Time `json:"changed,omitempty"`
	LastNotice  string    `json:"last_notice,omitempty"`
	Created     time.Time `json:"created"`
}

type automationStore struct {
	sync.Mutex
	Templates map[string]launchTemplate `json:"templates"`
	Schedules map[string]vpsSchedule    `json:"schedules"`
	Alarms    map[string]vpsAlarm       `json:"alarms"`
	file      string
}

func loadAutomation(dir string) *automationStore {
	d := &automationStore{file: filepath.Join(dir, "vps-automation.json")}
	if raw, err := os.ReadFile(d.file); err == nil {
		if json.Unmarshal(raw, d) != nil {
			log.Printf("vps-automation.json is invalid; starting empty")
		}
	}
	if d.Templates == nil {
		d.Templates = map[string]launchTemplate{}
	}
	if d.Schedules == nil {
		d.Schedules = map[string]vpsSchedule{}
	}
	if d.Alarms == nil {
		d.Alarms = map[string]vpsAlarm{}
	}
	return d
}

func (d *automationStore) save() error {
	if d.file == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(d.file), 0700); err != nil {
		return err
	}
	raw, err := json.Marshal(d)
	if err != nil {
		return err
	}
	if err = os.WriteFile(d.file+".tmp", raw, 0600); err != nil {
		return err
	}
	return os.Rename(d.file+".tmp", d.file)
}

func (s *Server) automationRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/launch-templates", s.auth(s.listLaunchTemplates))
	mux.HandleFunc("POST /api/launch-templates", s.auth(s.createLaunchTemplate))
	mux.HandleFunc("PUT /api/launch-templates/{tid}", s.auth(s.updateLaunchTemplate))
	mux.HandleFunc("DELETE /api/launch-templates/{tid}", s.auth(s.deleteLaunchTemplate))
	mux.HandleFunc("POST /api/launch-templates/{tid}/launch", s.auth(s.launchFromTemplate))
	mux.HandleFunc("POST /api/instances/{id}/template", s.auth(s.templateFromInstance))

	mux.HandleFunc("GET /api/instances/{id}/schedules", s.auth(s.listSchedules))
	mux.HandleFunc("POST /api/instances/{id}/schedules", s.auth(s.createSchedule))
	mux.HandleFunc("PUT /api/instances/{id}/schedules/{sid}", s.auth(s.updateSchedule))
	mux.HandleFunc("DELETE /api/instances/{id}/schedules/{sid}", s.auth(s.deleteSchedule))

	mux.HandleFunc("GET /api/instances/{id}/alarms", s.auth(s.listAlarms))
	mux.HandleFunc("POST /api/instances/{id}/alarms", s.auth(s.createAlarm))
	mux.HandleFunc("PUT /api/instances/{id}/alarms/{aid}", s.auth(s.updateAlarm))
	mux.HandleFunc("DELETE /api/instances/{id}/alarms/{aid}", s.auth(s.deleteAlarm))
}

// ---------- launch templates ----------

type templateInput struct {
	Name        string             `json:"name"`
	Description string             `json:"description"`
	Spec        proto.InstanceSpec `json:"spec"`
	WorkerID    string             `json:"worker_id"`
	AuthMethod  string             `json:"auth_method"`
	SSHKeyID    string             `json:"ssh_key_id"`
}

func (in templateInput) build() (launchTemplate, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 80 || strings.ContainsAny(name, "\x00\r\n") {
		return launchTemplate{}, errors.New("template name is required (max 80 characters)")
	}
	if len(in.Description) > 500 {
		return launchTemplate{}, errors.New("description is at most 500 characters")
	}
	sp := launchSpec(in.Spec)
	if sp.Image.Name == "" {
		sp.Image.Name, sp.Image.Version = "ubuntu", "24.04"
	}
	if sp.RAMMB < 128 || sp.CPU <= 0 || sp.DiskMB < 128 {
		return launchTemplate{}, errors.New("template needs RAM (>=128 MB), CPU and disk (>=128 MB)")
	}
	tags, err := normalizeTags(sp.Tags)
	if err != nil {
		return launchTemplate{}, err
	}
	sp.Tags = tags
	check := sp
	if err := applyUserData(&check); err != nil {
		return launchTemplate{}, err
	}
	auth := strings.ToLower(strings.TrimSpace(in.AuthMethod))
	if auth == "" {
		auth = "none"
	}
	if auth != "none" && auth != "key" {
		return launchTemplate{}, errors.New("templates support auth_method none (ConnectX) or key (saved PEM key)")
	}
	if auth == "key" && strings.TrimSpace(in.SSHKeyID) == "" {
		return launchTemplate{}, errors.New("auth_method key needs a saved ssh_key_id")
	}
	return launchTemplate{Name: name, Description: strings.TrimSpace(in.Description), Spec: sp, WorkerID: strings.TrimSpace(in.WorkerID), AuthMethod: auth, SSHKeyID: strings.TrimSpace(in.SSHKeyID)}, nil
}

func (s *Server) visibleTemplate(r *http.Request, id string) (launchTemplate, bool) {
	d := s.automation
	d.Lock()
	t, ok := d.Templates[id]
	d.Unlock()
	p := principalFrom(r)
	if !ok || (p.Kind != "admin" && !s.canAccessAccount(p, t.AccountID)) {
		return launchTemplate{}, false
	}
	return t, true
}

func (s *Server) listLaunchTemplates(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r)
	d := s.automation
	d.Lock()
	out := make([]launchTemplate, 0, len(d.Templates))
	for _, t := range d.Templates {
		if p.Kind == "admin" || s.canAccessAccount(p, t.AccountID) {
			out = append(out, t)
		}
	}
	d.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	writeJSON(w, http.StatusOK, map[string]any{"templates": out})
}

func (s *Server) createLaunchTemplate(w http.ResponseWriter, r *http.Request) {
	var in templateInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "invalid json")
		return
	}
	s.saveTemplate(w, r, "", in)
}

func (s *Server) updateLaunchTemplate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("tid")
	if _, ok := s.visibleTemplate(r, id); !ok {
		fail(w, http.StatusNotFound, "launch template not found")
		return
	}
	var in templateInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "invalid json")
		return
	}
	s.saveTemplate(w, r, id, in)
}

func (s *Server) saveTemplate(w http.ResponseWriter, r *http.Request, id string, in templateInput) {
	t, err := in.build()
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if t.SSHKeyID != "" {
		if _, ok := s.lookupSSHKeyFor(r, t.SSHKeyID); !ok {
			fail(w, http.StatusBadRequest, "selected PEM key was not found")
			return
		}
	}
	d := s.automation
	d.Lock()
	defer d.Unlock()
	now := time.Now().UTC()
	status := http.StatusOK
	if id == "" {
		id, status = "lt-"+randHex(8), http.StatusCreated
		t.Created, t.AccountID = now, s.stampAccount(principalFrom(r))
	} else {
		old := d.Templates[id]
		t.Created, t.AccountID = old.Created, old.AccountID
	}
	t.ID, t.Updated = id, now
	d.Templates[id] = t
	if err := d.save(); err != nil {
		fail(w, http.StatusInternalServerError, "could not save launch template")
		return
	}
	s.audit(r, "launch_template.save", id, t.Name, nil)
	writeJSON(w, status, t)
}

func (s *Server) deleteLaunchTemplate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("tid")
	if _, ok := s.visibleTemplate(r, id); !ok {
		fail(w, http.StatusNotFound, "launch template not found")
		return
	}
	d := s.automation
	d.Lock()
	delete(d.Templates, id)
	err := d.save()
	d.Unlock()
	if err != nil {
		fail(w, http.StatusInternalServerError, "could not delete launch template")
		return
	}
	s.audit(r, "launch_template.delete", id, "ok", nil)
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "deleted": true})
}

func (s *Server) templateFromInstance(w http.ResponseWriter, r *http.Request) {
	inst, err := s.Store.GetInstance(r.PathValue("id"))
	if err != nil {
		fail(w, http.StatusNotFound, "instance not found")
		return
	}
	var in struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in)
	if strings.TrimSpace(in.Name) == "" {
		in.Name = cloneName(inst, "") + "-template"
	}
	s.saveTemplate(w, r, "", templateInput{Name: in.Name, Description: in.Description, Spec: inst.Spec, AuthMethod: "none"})
}

func (s *Server) launchFromTemplate(w http.ResponseWriter, r *http.Request) {
	t, ok := s.visibleTemplate(r, r.PathValue("tid"))
	if !ok {
		fail(w, http.StatusNotFound, "launch template not found")
		return
	}
	var in struct {
		Name     string `json:"name"`
		Count    int    `json:"count"`
		WorkerID string `json:"worker_id"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in)
	if in.Count <= 0 {
		in.Count = 1
	}
	if in.Count > 10 {
		fail(w, http.StatusBadRequest, "launch at most 10 VPS at a time")
		return
	}
	base := dnsLabel(strings.TrimSpace(in.Name))
	if base == "" {
		base = dnsLabel(t.Name)
	}
	if base == "" {
		base = "vps"
	}
	worker := t.WorkerID
	if in.WorkerID != "" {
		worker = in.WorkerID
	}
	results := []map[string]any{}
	created := 0
	for n := 1; n <= in.Count; n++ {
		req := createReq{Spec: launchSpec(t.Spec), WorkerID: worker, AuthMethod: t.AuthMethod, SSHKeyID: t.SSHKeyID}
		req.Spec.Hostname = base
		if in.Count > 1 {
			req.Spec.Hostname = fmt.Sprintf("%s-%d", trimLabel(base, 60), n)
		}
		code, out := s.createInstanceAs(r.Context(), req)
		out["status"] = code
		results = append(results, out)
		if code != http.StatusCreated {
			break
		}
		created++
	}
	s.audit(r, "launch_template.launch", t.ID, fmt.Sprintf("%d/%d", created, in.Count), nil)
	status := http.StatusCreated
	if created == 0 {
		status = http.StatusConflict
		if c, ok := results[0]["status"].(int); ok {
			status = c
		}
	}
	writeJSON(w, status, map[string]any{"template_id": t.ID, "created": created, "requested": in.Count, "results": results})
}

func trimLabel(s string, n int) string {
	if len(s) > n {
		return strings.TrimRight(s[:n], "-")
	}
	return s
}

// ---------- scheduled actions ----------

var scheduleActions = map[string]bool{proto.ActionStart: true, proto.ActionStop: true, proto.ActionRestart: true, "backup": true}

type scheduleInput struct {
	Action  string `json:"action"`
	Cron    string `json:"cron"`
	Retain  int    `json:"retain"`
	Enabled *bool  `json:"enabled"`
}

func (in scheduleInput) apply(sc *vpsSchedule) error {
	action := strings.ToLower(strings.TrimSpace(in.Action))
	if !scheduleActions[action] {
		return errors.New("action must be start, stop, restart or backup")
	}
	cron := strings.Join(strings.Fields(in.Cron), " ")
	if _, err := parseApplicationCron(cron); err != nil {
		return fmt.Errorf("cron: %v (5 fields, UTC, e.g. 0 2 * * *)", err)
	}
	if action == "backup" {
		if in.Retain <= 0 {
			in.Retain = 7
		}
		if in.Retain > 90 {
			return errors.New("keep at most 90 scheduled backups")
		}
	} else {
		in.Retain = 0
	}
	sc.Action, sc.Cron, sc.Retain = action, cron, in.Retain
	if in.Enabled != nil {
		sc.Enabled = *in.Enabled
	}
	return nil
}

func (s *Server) listSchedules(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	d := s.automation
	d.Lock()
	out := []vpsSchedule{}
	for _, sc := range d.Schedules {
		if sc.InstanceID == id {
			out = append(out, sc)
		}
	}
	d.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	writeJSON(w, http.StatusOK, map[string]any{"schedules": out, "timezone": "UTC"})
}

func (s *Server) createSchedule(w http.ResponseWriter, r *http.Request) {
	inst, err := s.Store.GetInstance(r.PathValue("id"))
	if err != nil {
		fail(w, http.StatusNotFound, "instance not found")
		return
	}
	var in scheduleInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "invalid json")
		return
	}
	sc := vpsSchedule{ID: "sch-" + randHex(8), AccountID: inst.AccountID, InstanceID: inst.ID, Enabled: true, Created: time.Now().UTC()}
	if err := in.apply(&sc); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	d := s.automation
	d.Lock()
	n := 0
	for _, other := range d.Schedules {
		if other.InstanceID == inst.ID {
			n++
		}
	}
	if n >= 20 {
		d.Unlock()
		fail(w, http.StatusConflict, "at most 20 schedules per VPS")
		return
	}
	d.Schedules[sc.ID] = sc
	err = d.save()
	d.Unlock()
	if err != nil {
		fail(w, http.StatusInternalServerError, "could not save schedule")
		return
	}
	s.audit(r, "instance.schedule.create", inst.ID, sc.Action+" "+sc.Cron, nil)
	writeJSON(w, http.StatusCreated, sc)
}

func (s *Server) updateSchedule(w http.ResponseWriter, r *http.Request) {
	id, sid := r.PathValue("id"), r.PathValue("sid")
	var in scheduleInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "invalid json")
		return
	}
	d := s.automation
	d.Lock()
	defer d.Unlock()
	sc, ok := d.Schedules[sid]
	if !ok || sc.InstanceID != id {
		fail(w, http.StatusNotFound, "schedule not found")
		return
	}
	if err := in.apply(&sc); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	d.Schedules[sid] = sc
	if err := d.save(); err != nil {
		fail(w, http.StatusInternalServerError, "could not save schedule")
		return
	}
	s.audit(r, "instance.schedule.update", id, sc.Action+" "+sc.Cron, nil)
	writeJSON(w, http.StatusOK, sc)
}

func (s *Server) deleteSchedule(w http.ResponseWriter, r *http.Request) {
	id, sid := r.PathValue("id"), r.PathValue("sid")
	d := s.automation
	d.Lock()
	sc, ok := d.Schedules[sid]
	if !ok || sc.InstanceID != id {
		d.Unlock()
		fail(w, http.StatusNotFound, "schedule not found")
		return
	}
	delete(d.Schedules, sid)
	err := d.save()
	d.Unlock()
	if err != nil {
		fail(w, http.StatusInternalServerError, "could not delete schedule")
		return
	}
	s.audit(r, "instance.schedule.delete", id, sid, nil)
	writeJSON(w, http.StatusOK, map[string]any{"id": sid, "deleted": true})
}

// RunVPSAutomation drives scheduled actions and alarm evaluation.
func (s *Server) RunVPSAutomation(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		now := time.Now().UTC()
		s.runVPSSchedules(ctx, now)
		s.evaluateAlarms(ctx, now)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) recordScheduleResult(id, result string) {
	d := s.automation
	d.Lock()
	if sc, ok := d.Schedules[id]; ok {
		sc.LastResult = result
		d.Schedules[id] = sc
		_ = d.save()
	}
	d.Unlock()
}

func (s *Server) runVPSSchedules(ctx context.Context, now time.Time) {
	minute := now.Format("2006-01-02T15:04")
	d := s.automation
	d.Lock()
	due := []vpsSchedule{}
	for id, sc := range d.Schedules {
		if !sc.Enabled || sc.LastMinute == minute {
			continue
		}
		cron, err := parseApplicationCron(sc.Cron)
		if err != nil || !cron.matches(now) {
			continue
		}
		sc.LastMinute, sc.LastRun = minute, now
		d.Schedules[id] = sc
		due = append(due, sc)
	}
	if len(due) > 0 {
		_ = d.save()
	}
	d.Unlock()
	for _, sc := range due {
		s.recordScheduleResult(sc.ID, s.runSchedule(ctx, sc))
	}
}

func (s *Server) runSchedule(ctx context.Context, sc vpsSchedule) string {
	inst, err := s.Store.GetInstance(sc.InstanceID)
	if err != nil {
		d := s.automation
		d.Lock()
		delete(d.Schedules, sc.ID)
		_ = d.save()
		d.Unlock()
		return "VPS deleted"
	}
	if s.migrating(inst.ID) {
		return "skipped: VPS is moving"
	}
	switch sc.Action {
	case proto.ActionStart:
		if inst.State != proto.StateStopped {
			return "skipped: VPS is " + strings.ToLower(inst.State)
		}
		return queuedResult(s.queueLifecycle(inst.ID, proto.ActionStart, proto.StateStarting), "start queued")
	case proto.ActionStop:
		if inst.Spec.StopProtection {
			return "skipped: Stop Protection is on"
		}
		if inst.State != proto.StateRunning {
			return "skipped: VPS is " + strings.ToLower(inst.State)
		}
		return queuedResult(s.queueLifecycle(inst.ID, proto.ActionStop, proto.StateStopping), "stop queued")
	case proto.ActionRestart:
		if inst.State != proto.StateRunning {
			return "skipped: VPS is " + strings.ToLower(inst.State)
		}
		return queuedResult(s.queueLifecycle(inst.ID, proto.ActionRestart, proto.StateRestarting), "restart queued")
	case "backup":
		if inst.State != proto.StateRunning && inst.State != proto.StateStopped {
			return "skipped: VPS is " + strings.ToLower(inst.State)
		}
		if inst.State == proto.StateRunning && inst.Spec.StopProtection {
			return "skipped: a consistent backup stops the VPS and Stop Protection is on"
		}
		if _, busy := s.automationBusy.LoadOrStore(inst.ID, true); busy {
			return "skipped: another backup or clone is running"
		}
		go func() {
			defer s.automationBusy.Delete(inst.ID)
			backupID, err := s.snapshotInstance(ctx, inst.ID, inst.State == proto.StateRunning, func(string) {})
			if err != nil {
				s.recordScheduleResult(sc.ID, "backup failed: "+err.Error())
				return
			}
			s.recordScheduleResult(sc.ID, "backup "+backupID+" ready"+s.pruneScheduledBackups(sc.ID, backupID))
		}()
		return "backup started"
	}
	return "unknown action"
}

func queuedResult(err error, ok string) string {
	if err != nil {
		return "failed: " + err.Error()
	}
	return ok
}

// pruneScheduledBackups keeps the newest Retain backups made by this schedule.
func (s *Server) pruneScheduledBackups(scheduleID, backupID string) string {
	d := s.automation
	d.Lock()
	sc, ok := d.Schedules[scheduleID]
	if !ok {
		d.Unlock()
		return ""
	}
	s.usageMu.RLock()
	kept := []string{}
	for _, id := range append(sc.Backups, backupID) {
		if _, exists := s.backups[id]; exists {
			kept = append(kept, id)
		}
	}
	s.usageMu.RUnlock()
	var drop []string
	if sc.Retain > 0 && len(kept) > sc.Retain {
		drop = append(drop, kept[:len(kept)-sc.Retain]...)
		kept = kept[len(kept)-sc.Retain:]
	}
	sc.Backups = kept
	d.Schedules[scheduleID] = sc
	_ = d.save()
	d.Unlock()
	for _, id := range drop {
		s.queueBackupDelete(id)
	}
	if len(drop) > 0 {
		return fmt.Sprintf("; removed %d old", len(drop))
	}
	return ""
}

// ---------- alarms ----------

var alarmMetrics = map[string]string{"cpu": "CPU %", "ram": "Memory %", "disk": "Disk %", "net_in": "Network in MB/s", "net_out": "Network out MB/s"}

type alarmInput struct {
	Name       string   `json:"name"`
	Metric     string   `json:"metric"`
	Op         string   `json:"op"`
	Threshold  float64  `json:"threshold"`
	Minutes    int      `json:"minutes"`
	ChannelIDs []string `json:"channel_ids"`
	Action     string   `json:"action"`
	Enabled    *bool    `json:"enabled"`
}

func (s *Server) applyAlarm(in alarmInput, a *vpsAlarm, accountID string) error {
	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 80 {
		return errors.New("alarm name is required (max 80 characters)")
	}
	if _, ok := alarmMetrics[in.Metric]; !ok {
		return errors.New("metric must be cpu, ram, disk, net_in or net_out")
	}
	if in.Op != ">" && in.Op != "<" {
		return errors.New("op must be > or <")
	}
	if in.Threshold < 0 || (in.Metric == "cpu" || in.Metric == "ram" || in.Metric == "disk") && in.Threshold > 100 {
		return errors.New("threshold must be 0-100 for percent metrics and positive for network")
	}
	if in.Minutes <= 0 {
		in.Minutes = 5
	}
	if in.Minutes > 1440 {
		return errors.New("minutes must be at most 1440")
	}
	action := strings.ToLower(strings.TrimSpace(in.Action))
	if action == "" {
		action = "none"
	}
	if action != "none" && action != proto.ActionStop && action != proto.ActionRestart {
		return errors.New("action must be none, stop or restart")
	}
	channels := []string{}
	s.monitoring.Lock()
	for _, id := range in.ChannelIDs {
		c, ok := s.monitoring.Channels[id]
		if !ok || (accountID != "" && c.AccountID != "" && c.AccountID != accountID) {
			s.monitoring.Unlock()
			return fmt.Errorf("alert channel %s not found", id)
		}
		channels = append(channels, id)
	}
	s.monitoring.Unlock()
	if len(channels) == 0 && action == "none" {
		return errors.New("pick at least one alert channel or an action")
	}
	a.Name, a.Metric, a.Op, a.Threshold, a.Minutes, a.ChannelIDs, a.Action = name, in.Metric, in.Op, in.Threshold, in.Minutes, channels, action
	if in.Enabled != nil {
		a.Enabled = *in.Enabled
	}
	a.BreachSince = time.Time{}
	return nil
}

func (s *Server) listAlarms(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "instance not found")
		return
	}
	d := s.automation
	d.Lock()
	out := []vpsAlarm{}
	for _, a := range d.Alarms {
		if a.InstanceID == id {
			out = append(out, a)
		}
	}
	d.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	channels := []map[string]string{}
	s.monitoring.Lock()
	for _, c := range s.monitoring.Channels {
		if c.Enabled && (inst.AccountID == "" || c.AccountID == "" || c.AccountID == inst.AccountID) {
			channels = append(channels, map[string]string{"id": c.ID, "name": c.Name, "type": c.Type})
		}
	}
	s.monitoring.Unlock()
	sort.Slice(channels, func(i, j int) bool { return channels[i]["name"] < channels[j]["name"] })
	writeJSON(w, http.StatusOK, map[string]any{"alarms": out, "channels": channels, "metrics": alarmMetrics})
}

func (s *Server) createAlarm(w http.ResponseWriter, r *http.Request) {
	inst, err := s.Store.GetInstance(r.PathValue("id"))
	if err != nil {
		fail(w, http.StatusNotFound, "instance not found")
		return
	}
	var in alarmInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "invalid json")
		return
	}
	a := vpsAlarm{ID: "alm-" + randHex(8), AccountID: inst.AccountID, InstanceID: inst.ID, Enabled: true, State: "INSUFFICIENT_DATA", Created: time.Now().UTC()}
	if err := s.applyAlarm(in, &a, inst.AccountID); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	d := s.automation
	d.Lock()
	d.Alarms[a.ID] = a
	err = d.save()
	d.Unlock()
	if err != nil {
		fail(w, http.StatusInternalServerError, "could not save alarm")
		return
	}
	s.audit(r, "instance.alarm.create", inst.ID, a.Name, nil)
	writeJSON(w, http.StatusCreated, a)
}

func (s *Server) updateAlarm(w http.ResponseWriter, r *http.Request) {
	id, aid := r.PathValue("id"), r.PathValue("aid")
	var in alarmInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "invalid json")
		return
	}
	d := s.automation
	d.Lock()
	a, ok := d.Alarms[aid]
	d.Unlock()
	if !ok || a.InstanceID != id {
		fail(w, http.StatusNotFound, "alarm not found")
		return
	}
	if err := s.applyAlarm(in, &a, a.AccountID); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	a.State = "INSUFFICIENT_DATA"
	d.Lock()
	d.Alarms[aid] = a
	err := d.save()
	d.Unlock()
	if err != nil {
		fail(w, http.StatusInternalServerError, "could not save alarm")
		return
	}
	s.audit(r, "instance.alarm.update", id, a.Name, nil)
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) deleteAlarm(w http.ResponseWriter, r *http.Request) {
	id, aid := r.PathValue("id"), r.PathValue("aid")
	d := s.automation
	d.Lock()
	a, ok := d.Alarms[aid]
	if !ok || a.InstanceID != id {
		d.Unlock()
		fail(w, http.StatusNotFound, "alarm not found")
		return
	}
	delete(d.Alarms, aid)
	err := d.save()
	d.Unlock()
	if err != nil {
		fail(w, http.StatusInternalServerError, "could not delete alarm")
		return
	}
	s.audit(r, "instance.alarm.delete", id, a.Name, nil)
	writeJSON(w, http.StatusOK, map[string]any{"id": aid, "deleted": true})
}

func alarmValue(metric string, inst store.Instance, m proto.InstanceMetrics) (float64, bool) {
	switch metric {
	case "cpu":
		return m.CPUPercent, true
	case "ram":
		limit := float64(m.MemoryLimitBytes)
		if limit == 0 {
			limit = float64(inst.Spec.RAMMB) * (1 << 20)
		}
		if limit == 0 {
			return 0, false
		}
		return float64(m.MemoryCurrentBytes) / limit * 100, true
	case "disk":
		if inst.Spec.DiskMB <= 0 {
			return 0, false
		}
		return float64(m.DiskUsageBytes) / float64(inst.Spec.DiskMB<<20) * 100, true
	case "net_in":
		return float64(m.NetRxBps) / 1e6, true
	case "net_out":
		return float64(m.NetTxBps) / 1e6, true
	}
	return 0, false
}

type alarmTransition struct {
	alarm vpsAlarm
	inst  store.Instance
}

func (s *Server) evaluateAlarms(ctx context.Context, now time.Time) {
	instances, _ := s.Store.ListInstances()
	byID := map[string]store.Instance{}
	for _, inst := range instances {
		byID[inst.ID] = inst
	}
	s.usageMu.RLock()
	usage := map[string]proto.InstanceMetrics{}
	for id, m := range s.usage {
		usage[id] = m
	}
	s.usageMu.RUnlock()

	d := s.automation
	d.Lock()
	fired := []alarmTransition{}
	changed := false
	for id, a := range d.Alarms {
		inst, ok := byID[a.InstanceID]
		if !ok {
			delete(d.Alarms, id)
			changed = true
			continue
		}
		if !a.Enabled {
			continue
		}
		m, hasData := usage[inst.ID]
		value, valid := alarmValue(a.Metric, inst, m)
		if inst.State != proto.StateRunning || !hasData || !valid {
			if a.State != "INSUFFICIENT_DATA" && a.State != "ALARM" {
				a.State, a.Changed, a.BreachSince = "INSUFFICIENT_DATA", now, time.Time{}
				d.Alarms[id] = a
				changed = true
			}
			continue
		}
		a.Value = value
		breach := (a.Op == ">" && value > a.Threshold) || (a.Op == "<" && value < a.Threshold)
		switch {
		case breach && a.BreachSince.IsZero():
			a.BreachSince = now
		case breach && a.State != "ALARM" && now.Sub(a.BreachSince) >= time.Duration(a.Minutes)*time.Minute:
			a.State, a.Changed = "ALARM", now
			fired = append(fired, alarmTransition{a, inst})
			changed = true
		case !breach:
			a.BreachSince = time.Time{}
			if a.State != "OK" {
				if a.State == "ALARM" {
					fired = append(fired, alarmTransition{a, inst})
				}
				a.State, a.Changed = "OK", now
				changed = true
			}
		}
		d.Alarms[id] = a
	}
	if changed {
		_ = d.save()
	}
	d.Unlock()
	for _, t := range fired {
		s.fireAlarm(ctx, t.alarm, t.inst)
	}
}

func (s *Server) fireAlarm(ctx context.Context, a vpsAlarm, inst store.Instance) {
	name := inst.Spec.Hostname
	if name == "" {
		name = inst.ID
	}
	unit := "%"
	if strings.HasPrefix(a.Metric, "net_") {
		unit = " MB/s"
	}
	text := fmt.Sprintf("CloFix alarm %s: %s on VPS %s (%s) is %.1f%s (%s %.1f%s for %d min)", a.State, a.Name, name, inst.ID, a.Value, unit, a.Op, a.Threshold, unit, a.Minutes)
	notice := ""
	if a.State == "ALARM" && a.Action != "none" {
		cur, err := s.Store.GetInstance(inst.ID)
		switch {
		case err != nil:
		case a.Action == proto.ActionStop && cur.Spec.StopProtection:
			notice = "stop skipped: Stop Protection is on"
		case cur.State == proto.StateRunning && a.Action == proto.ActionStop:
			notice = queuedResult(s.queueLifecycle(inst.ID, proto.ActionStop, proto.StateStopping), "VPS stop queued")
		case cur.State == proto.StateRunning && a.Action == proto.ActionRestart:
			notice = queuedResult(s.queueLifecycle(inst.ID, proto.ActionRestart, proto.StateRestarting), "VPS restart queued")
		}
		if notice != "" {
			text += " · " + notice
		}
	}
	channels := []alertChannel{}
	s.monitoring.Lock()
	for _, id := range a.ChannelIDs {
		if c, ok := s.monitoring.Channels[id]; ok && c.Enabled {
			channels = append(channels, c)
		}
	}
	s.monitoring.Unlock()
	extra := map[string]any{"event": "vps-alarm", "state": a.State, "alarm_id": a.ID, "instance_id": inst.ID, "metric": a.Metric, "value": a.Value, "threshold": a.Threshold}
	results := []string{}
	for _, c := range channels {
		cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		results = append(results, c.Name+": "+sendWebhookAlert(cctx, c, text, extra))
		cancel()
	}
	if notice != "" {
		results = append(results, notice)
	}
	d := s.automation
	d.Lock()
	if cur, ok := d.Alarms[a.ID]; ok {
		cur.LastNotice = strings.Join(results, "; ")
		d.Alarms[a.ID] = cur
		_ = d.save()
	}
	d.Unlock()
}
