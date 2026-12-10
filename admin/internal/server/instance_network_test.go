package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/clofix/filevps/admin/internal/store"
	"github.com/clofix/filevps/worker/pkg/proto"
)

func networkFixture(t *testing.T) (*Server, *store.MemoryStore) {
	s, m := newSrv(t)
	m.UpsertWorker(migrationWorker("w-a"))
	for _, inst := range []store.Instance{
		{ID: "vps-net0001", WorkerID: "w-a", State: proto.StateRunning, Spec: proto.InstanceSpec{IPAddress: "10.231.0.2", SSHPort: 22002}},
		{ID: "vps-net0002", WorkerID: "w-a", State: proto.StateStopped, Spec: proto.InstanceSpec{IPAddress: "10.231.0.3", SSHPort: 22003}},
	} {
		m.SaveInstance(inst)
	}
	return s, m
}

func TestUpdateInstanceNetworkAssignsAndRollsBack(t *testing.T) {
	s, m := networkFixture(t)
	h := s.AdminHandler()
	for body, want := range map[string]int{
		`{"ip_address":"10.231.0.3"}`:   409, // used by the other VPS
		`{"ip_address":"10.231.0.1"}`:   400, // gateway
		`{"ip_address":"10.232.0.9"}`:   400, // outside the VPC
		`{"ip_address":"10.231.128.5"}`: 400, // managed-app range
		`{"ip_address":"nope"}`:         400,
	} {
		if got := do(h, "POST", "/api/instances/vps-net0001/network", body, tok); got.Code != want {
			t.Fatalf("%s: got %d want %d: %s", body, got.Code, want, got.Body.String())
		}
	}
	got := do(h, "POST", "/api/instances/vps-net0001/network", `{"ip_address":"10.231.0.50"}`, tok)
	if got.Code != 202 {
		t.Fatal(got.Code, got.Body.String())
	}
	inst, _ := m.GetInstance("vps-net0001")
	if inst.Spec.IPAddress != "10.231.0.50" || inst.Spec.VPCID != vpcDefaultID {
		t.Fatalf("spec not updated: %+v", inst.Spec)
	}
	ops, _ := m.TakeOps("w-a")
	if len(ops) != 1 || ops[0].Action != proto.ActionUpdateNetwork || ops[0].Spec.IPAddress != "10.231.0.50" {
		t.Fatalf("ops: %+v", ops)
	}
	if busy := do(h, "POST", "/api/instances/vps-net0001/network", `{"ip_address":"10.231.0.51"}`, tok); busy.Code != 409 {
		t.Fatal("second change while pending", busy.Code)
	}
	s.completeNetworkUpdate(inst, proto.OpResult{OpID: ops[0].ID, OK: false, Error: "nsenter failed"})
	inst, _ = m.GetInstance("vps-net0001")
	if inst.Spec.IPAddress != "10.231.0.2" || inst.Error == "" {
		t.Fatalf("failed op must restore the old address: %+v %q", inst.Spec, inst.Error)
	}

	got = do(h, "POST", "/api/instances/vps-net0002/network", `{"ip_address":""}`, tok)
	if got.Code != 202 {
		t.Fatal(got.Code, got.Body.String())
	}
	var out struct {
		IP string `json:"ip_address"`
	}
	_ = json.Unmarshal(got.Body.Bytes(), &out)
	if out.IP == "" || out.IP == "10.231.0.2" {
		t.Fatalf("auto-pick returned %q", out.IP)
	}
	ops, _ = m.TakeOps("w-a")
	stopped, _ := m.GetInstance("vps-net0002")
	s.completeNetworkUpdate(stopped, proto.OpResult{OpID: ops[0].ID, OK: true})
	if s.networkChangePending("vps-net0002") {
		t.Fatal("successful op must clear the pending change")
	}

	view := do(h, "GET", "/api/instances/vps-net0001/network", "", tok)
	if view.Code != 200 {
		t.Fatal(view.Code, view.Body.String())
	}
}

func TestUpdateInstanceNetworkRefusesClusterNodes(t *testing.T) {
	s, _ := networkFixture(t)
	s.clusters.Lock()
	s.clusters.Items["cs-0000000000000001"] = clusterService{ID: "cs-0000000000000001", Name: "redis", Nodes: []clusterServiceNode{{InstanceID: "vps-net0001"}}}
	s.clusters.Unlock()
	if got := do(s.AdminHandler(), "POST", "/api/instances/vps-net0001/network", `{"ip_address":"10.231.0.60"}`, tok); got.Code != 409 {
		t.Fatal(got.Code, got.Body.String())
	}
}

func TestChangeVPSVPC(t *testing.T) {
	s, m := networkFixture(t)
	h := s.AdminHandler()
	created := do(h, "POST", "/api/vpcs", `{"name":"backend","cidr":"10.231.20.0/24"}`, tok)
	if created.Code != 201 {
		t.Fatal(created.Code, created.Body.String())
	}
	var v struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(created.Body.Bytes(), &v)
	if got := do(h, "POST", "/api/instances/vps-net0001/network", `{"vpc_id":"`+v.ID+`","ip_address":"10.231.0.40"}`, tok); got.Code != 400 {
		t.Fatal("IP outside the new VPC", got.Code, got.Body.String())
	}
	if got := do(h, "POST", "/api/instances/vps-net0002/network", `{"ip_address":"10.231.20.9"}`, tok); got.Code != 400 {
		t.Fatal("default-VPC VPS cannot take an address of another VPC", got.Code)
	}
	got := do(h, "POST", "/api/instances/vps-net0001/network", `{"vpc_id":"`+v.ID+`"}`, tok)
	if got.Code != 202 {
		t.Fatal(got.Code, got.Body.String())
	}
	inst, _ := m.GetInstance("vps-net0001")
	if inst.Spec.VPCID != v.ID || !strings.HasPrefix(inst.Spec.IPAddress, "10.231.20.") {
		t.Fatalf("VPC move: %+v", inst.Spec)
	}
}
