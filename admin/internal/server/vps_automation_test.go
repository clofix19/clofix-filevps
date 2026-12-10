package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/clofix/filevps/admin/internal/store"
	"github.com/clofix/filevps/worker/pkg/proto"
)

func automationFixture(t *testing.T) (*Server, *store.MemoryStore) {
	s, m := newSrv(t)
	m.UpsertWorker(migrationWorker("w-a"))
	m.SaveInstance(store.Instance{ID: "vps-auto001", WorkerID: "w-a", State: proto.StateRunning, Spec: proto.InstanceSpec{
		Hostname: "web", Image: proto.ImageRef{Name: "ubuntu", Version: "24.04"}, RAMMB: 512, CPU: 1, DiskMB: 2048, IPAddress: "10.231.0.2", SSHPort: 22002,
		PortMappings: []proto.PortMapping{{Protocol: "tcp", HostPort: 30001, GuestPort: 8080}}, Tags: map[string]string{"env": "prod"},
	}})
	return s, m
}

func TestTagsStopProtectionAndUserData(t *testing.T) {
	s, m := automationFixture(t)
	h := s.AdminHandler()
	if got := do(h, "PUT", "/api/instances/vps-auto001/tags", `{"tags":{"clofix:x":"1"}}`, tok); got.Code != 400 {
		t.Fatal("reserved prefix", got.Code)
	}
	if got := do(h, "PUT", "/api/instances/vps-auto001/tags", `{"tags":{"env":"staging","team":"web"}}`, tok); got.Code != 200 {
		t.Fatal(got.Code, got.Body.String())
	}
	if got := do(h, "GET", "/api/instances?tag=team=web", "", tok); !strings.Contains(got.Body.String(), "vps-auto001") {
		t.Fatal("tag filter should match", got.Body.String())
	}
	if got := do(h, "GET", "/api/instances?tag=team=db", "", tok); strings.Contains(got.Body.String(), "vps-auto001") {
		t.Fatal("tag filter should not match")
	}
	if got := do(h, "POST", "/api/instances/vps-auto001/stop-protection", `{"enabled":true}`, tok); got.Code != 200 {
		t.Fatal(got.Code, got.Body.String())
	}
	if got := do(h, "POST", "/api/instances/vps-auto001/stop", "", tok); got.Code != 409 {
		t.Fatal("stop must be refused", got.Code)
	}
	if got := do(h, "POST", "/api/instances/vps-auto001/restart", "", tok); got.Code != 202 {
		t.Fatal("restart is still allowed", got.Code, got.Body.String())
	}
	m.TakeOps("w-a")

	body := `{"spec":{"hostname":"ud","ram_mb":512,"cpu":1,"disk_mb":2048,"protection_mode":true,"user_data":"#!/bin/sh\necho hi"}}`
	if got := do(h, "POST", "/api/instances", body, tok); got.Code != 400 {
		t.Fatal("user data with protection on", got.Code, got.Body.String())
	}
	body = `{"spec":{"hostname":"ud","ram_mb":512,"cpu":1,"disk_mb":2048,"user_data":"#!/bin/sh\necho hi","tags":{"role":"api"}}}`
	got := do(h, "POST", "/api/instances", body, tok)
	if got.Code != 201 {
		t.Fatal(got.Code, got.Body.String())
	}
	var out struct {
		Instance store.Instance `json:"instance"`
	}
	_ = json.Unmarshal(got.Body.Bytes(), &out)
	if out.Instance.Spec.ProtectionMode == nil || *out.Instance.Spec.ProtectionMode || out.Instance.Spec.Tags["role"] != "api" {
		t.Fatalf("user data must default protection off and keep tags: %+v", out.Instance.Spec)
	}
}

func TestCloneAndLaunchTemplate(t *testing.T) {
	s, m := automationFixture(t)
	h := s.AdminHandler()
	got := do(h, "POST", "/api/instances/vps-auto001/clone", `{"name":"web-copy"}`, tok)
	if got.Code != 201 {
		t.Fatal(got.Code, got.Body.String())
	}
	var out struct {
		Instance store.Instance `json:"instance"`
	}
	_ = json.Unmarshal(got.Body.Bytes(), &out)
	c := out.Instance
	if c.ID == "vps-auto001" || c.Spec.Hostname != "web-copy" || c.Spec.RAMMB != 512 || c.Spec.Tags["env"] != "prod" {
		t.Fatalf("clone spec: %+v", c.Spec)
	}
	if len(c.Spec.PortMappings) != 0 || c.Spec.IPAddress == "10.231.0.2" || c.Spec.IPAddress == "" {
		t.Fatalf("clone must get its own address and no custom host ports: %+v", c.Spec)
	}

	got = do(h, "POST", "/api/instances/vps-auto001/template", `{"name":"web tier"}`, tok)
	if got.Code != 201 {
		t.Fatal(got.Code, got.Body.String())
	}
	var tpl launchTemplate
	_ = json.Unmarshal(got.Body.Bytes(), &tpl)
	got = do(h, "POST", "/api/launch-templates/"+tpl.ID+"/launch", `{"name":"api","count":2}`, tok)
	if got.Code != 201 || !strings.Contains(got.Body.String(), `"created":2`) {
		t.Fatal(got.Code, got.Body.String())
	}
	names := map[string]bool{}
	instances, _ := m.ListInstances()
	for _, i := range instances {
		names[i.Spec.Hostname] = true
	}
	if !names["api-1"] || !names["api-2"] {
		t.Fatalf("template launch names: %v", names)
	}
	if got := do(h, "GET", "/api/launch-templates", "", tok); !strings.Contains(got.Body.String(), tpl.ID) {
		t.Fatal("list", got.Body.String())
	}
	if got := do(h, "DELETE", "/api/launch-templates/"+tpl.ID, "", tok); got.Code != 200 {
		t.Fatal(got.Code)
	}
}

func TestScheduledStopRespectsStopProtection(t *testing.T) {
	s, m := automationFixture(t)
	h := s.AdminHandler()
	if got := do(h, "POST", "/api/instances/vps-auto001/schedules", `{"action":"stop","cron":"bad"}`, tok); got.Code != 400 {
		t.Fatal("bad cron", got.Code)
	}
	got := do(h, "POST", "/api/instances/vps-auto001/schedules", `{"action":"stop","cron":"30 1 * * *"}`, tok)
	if got.Code != 201 {
		t.Fatal(got.Code, got.Body.String())
	}
	var sc vpsSchedule
	_ = json.Unmarshal(got.Body.Bytes(), &sc)
	at := time.Date(2026, 12, 10, 1, 30, 0, 0, time.UTC)
	s.runVPSSchedules(context.Background(), at)
	inst, _ := m.GetInstance("vps-auto001")
	if inst.State != proto.StateStopping {
		t.Fatal("scheduled stop should queue", inst.State)
	}
	s.runVPSSchedules(context.Background(), at.Add(10*time.Second))
	if ops, _ := m.TakeOps("w-a"); len(ops) != 1 {
		t.Fatalf("same minute must run once: %d ops", len(ops))
	}

	inst.State, inst.Spec.StopProtection = proto.StateRunning, true
	m.SaveInstance(inst)
	s.runVPSSchedules(context.Background(), at.Add(24*time.Hour))
	s.automation.Lock()
	result := s.automation.Schedules[sc.ID].LastResult
	s.automation.Unlock()
	if !strings.Contains(result, "Stop Protection") {
		t.Fatal("protected VPS must be skipped:", result)
	}
}

func TestAlarmFiresActionAfterDuration(t *testing.T) {
	s, m := automationFixture(t)
	h := s.AdminHandler()
	if got := do(h, "POST", "/api/instances/vps-auto001/alarms", `{"name":"cpu","metric":"cpu","op":">","threshold":80,"minutes":5}`, tok); got.Code != 400 {
		t.Fatal("alarm without channel or action", got.Code)
	}
	got := do(h, "POST", "/api/instances/vps-auto001/alarms", `{"name":"cpu hot","metric":"cpu","op":">","threshold":80,"minutes":5,"action":"restart"}`, tok)
	if got.Code != 201 {
		t.Fatal(got.Code, got.Body.String())
	}
	var a vpsAlarm
	_ = json.Unmarshal(got.Body.Bytes(), &a)
	s.usageMu.Lock()
	s.usage["vps-auto001"] = proto.InstanceMetrics{CPUPercent: 95}
	s.usageMu.Unlock()
	start := time.Now().UTC()
	s.evaluateAlarms(context.Background(), start)
	s.evaluateAlarms(context.Background(), start.Add(4*time.Minute))
	if inst, _ := m.GetInstance("vps-auto001"); inst.State != proto.StateRunning {
		t.Fatal("must wait for the full duration", inst.State)
	}
	s.evaluateAlarms(context.Background(), start.Add(5*time.Minute))
	inst, _ := m.GetInstance("vps-auto001")
	s.automation.Lock()
	state := s.automation.Alarms[a.ID].State
	s.automation.Unlock()
	if state != "ALARM" || inst.State != proto.StateRestarting {
		t.Fatalf("alarm state %s, VPS %s", state, inst.State)
	}
	s.usageMu.Lock()
	s.usage["vps-auto001"] = proto.InstanceMetrics{CPUPercent: 10}
	s.usageMu.Unlock()
	inst.State = proto.StateRunning
	m.SaveInstance(inst)
	s.evaluateAlarms(context.Background(), start.Add(6*time.Minute))
	s.automation.Lock()
	state = s.automation.Alarms[a.ID].State
	s.automation.Unlock()
	if state != "OK" {
		t.Fatal("alarm should recover", state)
	}
}

func TestSecondaryIPs(t *testing.T) {
	s, m := networkFixture(t)
	h := s.AdminHandler()
	if got := do(h, "POST", "/api/instances/vps-net0001/network", `{"ip_address":"10.231.0.2","secondary_ips":["10.231.0.3"]}`, tok); got.Code != 409 {
		t.Fatal("secondary used by other VPS", got.Code, got.Body.String())
	}
	if got := do(h, "POST", "/api/instances/vps-net0001/network", `{"ip_address":"10.231.0.2","secondary_ips":["10.231.0.2"]}`, tok); got.Code != 400 {
		t.Fatal("secondary equals primary", got.Code)
	}
	got := do(h, "POST", "/api/instances/vps-net0001/network", `{"ip_address":"10.231.0.2","secondary_ips":["10.231.0.70","10.231.0.71"]}`, tok)
	if got.Code != 202 {
		t.Fatal(got.Code, got.Body.String())
	}
	ops, _ := m.TakeOps("w-a")
	if len(ops) != 1 || len(ops[0].Spec.SecondaryIPs) != 2 {
		t.Fatalf("ops: %+v", ops)
	}
	s.completeNetworkUpdate(store.Instance{ID: "vps-net0001"}, proto.OpResult{OpID: ops[0].ID, OK: true})
	if got := do(h, "POST", "/api/instances/vps-net0002/network", `{"ip_address":"10.231.0.70"}`, tok); got.Code != 409 {
		t.Fatal("a secondary IP must count as used", got.Code, got.Body.String())
	}
}

func TestCloneWithData(t *testing.T) {
	old := migrationPoll
	migrationPoll = 5 * time.Millisecond
	defer func() { migrationPoll = old }()
	s, m := automationFixture(t)
	stop := make(chan struct{})
	defer close(stop)
	seen := map[string][]string{}
	go fakeWorkers(t, s, m, stop, seen)
	got := do(s.AdminHandler(), "POST", "/api/instances/vps-auto001/clone", `{"name":"web-data","with_data":true}`, tok)
	if got.Code != 202 {
		t.Fatal(got.Code, got.Body.String())
	}
	deadline := time.Now().Add(5 * time.Second)
	var view map[string]any
	for time.Now().Before(deadline) {
		if view = s.cloneView("vps-auto001"); view != nil && view["state"] != "RUNNING" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if view == nil || view["state"] != "SUCCEEDED" {
		t.Fatalf("clone job: %+v", view)
	}
	c, err := m.GetInstance(view["clone_id"].(string))
	if err != nil || c.Spec.Hostname != "web-data" || c.Spec.BackupID == "" {
		t.Fatalf("clone instance: %+v %v", c.Spec, err)
	}
}
