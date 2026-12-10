package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/clofix/filevps/admin/internal/store"
	"github.com/clofix/filevps/worker/pkg/proto"
)

// pendingNetworkChange remembers the address a VPS had before an update-network
// op so a failed op on the worker can be rolled back in the controller.
type pendingNetworkChange struct {
	OpID   string
	OldIP  string
	OldVPC string
	OldSec []string
	Queued time.Time
}

// A worker that never answers must not lock the VPS network forever.
const networkChangeTTL = 10 * time.Minute

func (s *Server) networkChangePending(id string) bool {
	raw, ok := s.networkChanges.Load(id)
	if !ok {
		return false
	}
	if time.Since(raw.(pendingNetworkChange).Queued) > networkChangeTTL {
		s.networkChanges.Delete(id)
		return false
	}
	return true
}

type networkVPCOption struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	CIDR      string `json:"cidr"`
	Default   bool   `json:"default"`
	Suggested string `json:"suggested,omitempty"`
}

func (s *Server) getInstanceNetwork(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	inst, err := s.getVisibleInstance(r, id)
	if err != nil {
		fail(w, http.StatusNotFound, "instance not found")
		return
	}
	instances, err := s.Store.ListInstances()
	if err != nil {
		fail(w, http.StatusInternalServerError, "could not list instances")
		return
	}
	p := principalFrom(r)
	current := s.instanceVPCID(inst)
	options := []networkVPCOption{}
	for _, v := range s.vpcViews() {
		if !s.canUseVPC(p, v.vpc) {
			continue
		}
		opt := networkVPCOption{ID: v.ID, Name: v.Name, CIDR: v.CIDR, Default: v.Default}
		if ip, err := s.pickInstanceIP(v.vpc, inst.ID, "", instances); err == nil {
			opt.Suggested = ip
		}
		options = append(options, opt)
	}
	pending := s.networkChangePending(id)
	writeJSON(w, http.StatusOK, map[string]any{
		"id": id, "vpc_id": current, "ip_address": inst.Spec.IPAddress, "secondary_ips": inst.Spec.SecondaryIPs, "gateway": vpcDefaultGW, "max_secondary": maxSecondaryIPs,
		"pending": pending, "vpcs": options,
	})
}

func (s *Server) updateInstanceNetwork(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	var in struct {
		VPCID        string    `json:"vpc_id"`
		IPAddress    string    `json:"ip_address"`
		SecondaryIPs *[]string `json:"secondary_ips"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "invalid json")
		return
	}
	p := principalFrom(r)
	s.placeMu.Lock()
	defer s.placeMu.Unlock()
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "instance not found")
		return
	}
	if inst.State != proto.StateRunning && inst.State != proto.StateStopped {
		fail(w, http.StatusConflict, "the network can only be edited while the VPS is running or stopped")
		return
	}
	if s.migrating(id) {
		fail(w, http.StatusConflict, "the VPS is moving to another worker")
		return
	}
	if s.networkChangePending(id) {
		fail(w, http.StatusConflict, "a network change is still being applied")
		return
	}
	if name := s.clusterMembership(id); name != "" {
		fail(w, http.StatusConflict, fmt.Sprintf("the VPS is a node of cluster service %q; its address is part of the cluster configuration", name))
		return
	}
	wk, err := s.Store.GetWorker(inst.WorkerID)
	if err != nil || wk.Status != "active" {
		fail(w, http.StatusConflict, "assigned worker is unavailable")
		return
	}
	vpcID := strings.TrimSpace(in.VPCID)
	if vpcID == "" {
		vpcID = s.instanceVPCID(inst)
	}
	v, err := s.lookupVPC(vpcID)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if !s.canUseVPC(p, v) {
		fail(w, http.StatusForbidden, "VPC not available for this account")
		return
	}
	instances, err := s.Store.ListInstances()
	if err != nil {
		fail(w, http.StatusInternalServerError, "could not list instances")
		return
	}
	requested := strings.TrimSpace(in.IPAddress)
	secondary := inst.Spec.SecondaryIPs
	if in.SecondaryIPs != nil {
		secondary = *in.SecondaryIPs
	}
	if requested == inst.Spec.IPAddress && v.ID == s.instanceVPCID(inst) && sameIPs(secondary, inst.Spec.SecondaryIPs) {
		writeJSON(w, http.StatusOK, map[string]any{"id": id, "vpc_id": v.ID, "ip_address": inst.Spec.IPAddress, "secondary_ips": inst.Spec.SecondaryIPs, "unchanged": true})
		return
	}
	ip, err := s.pickInstanceIP(v, id, requested, instances)
	if err != nil {
		fail(w, statusForNetworkError(err), err.Error())
		return
	}
	secondary, err = s.validSecondaryIPs(v, id, ip, secondary, instances)
	if err != nil {
		fail(w, statusForNetworkError(err), err.Error())
		return
	}
	previous := inst
	change := pendingNetworkChange{OpID: id + "/" + proto.ActionUpdateNetwork + "/" + randHex(4), OldIP: inst.Spec.IPAddress, OldVPC: inst.Spec.VPCID, OldSec: inst.Spec.SecondaryIPs, Queued: time.Now()}
	inst.Spec.IPAddress, inst.Spec.VPCID, inst.Spec.SecondaryIPs = ip, v.ID, secondary
	if strings.HasPrefix(inst.Error, "network update failed:") {
		inst.Error = ""
	}
	if err := s.Store.SaveInstance(inst); err != nil {
		fail(w, http.StatusInternalServerError, "could not save VPS")
		return
	}
	spec := inst.Spec
	s.networkChanges.Store(id, change)
	if err := s.Store.QueueOp(inst.WorkerID, proto.Operation{ID: change.OpID, Action: proto.ActionUpdateNetwork, InstanceID: id, Spec: &spec}); err != nil {
		s.networkChanges.Delete(id)
		_ = s.Store.SaveInstance(previous)
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, "instance.network.update", id, fmt.Sprintf("%s %s -> %s", v.ID, change.OldIP, ip), nil)
	writeJSON(w, http.StatusAccepted, map[string]any{"id": id, "vpc_id": v.ID, "ip_address": ip, "secondary_ips": secondary, "previous_ip": change.OldIP, "queued": true})
}

// completeNetworkUpdate runs on the worker result: success refreshes address
// consumers (edge WAF backend); failure restores the previous address.
func (s *Server) completeNetworkUpdate(inst store.Instance, res proto.OpResult) {
	raw, ok := s.networkChanges.Load(inst.ID)
	if !ok {
		return
	}
	change := raw.(pendingNetworkChange)
	if change.OpID != res.OpID {
		return
	}
	s.networkChanges.Delete(inst.ID)
	if res.OK {
		if strings.HasPrefix(inst.Error, "network update failed:") {
			inst.Error = ""
			_ = s.Store.SaveInstance(inst)
		}
		for _, b := range s.waf.list() {
			if b.TargetKind == "vps" && b.TargetID == inst.ID && b.State == "ACTIVE" {
				_ = s.queueVPSWAFUpdate(b)
			}
		}
		return
	}
	s.placeMu.Lock()
	defer s.placeMu.Unlock()
	current, err := s.Store.GetInstance(inst.ID)
	if err != nil {
		return
	}
	current.Spec.IPAddress, current.Spec.VPCID, current.Spec.SecondaryIPs = change.OldIP, change.OldVPC, change.OldSec
	current.Error = "network update failed: " + res.Error
	_ = s.Store.SaveInstance(current)
}

func (s *Server) instanceVPCID(inst store.Instance) string {
	s.vpcs.Lock()
	defer s.vpcs.Unlock()
	return s.resourceVPCIDLocked(inst.Spec.VPCID, inst.Spec.IPAddress)
}

func (s *Server) canUseVPC(p iamPrincipal, v vpc) bool {
	return v.Default || p.Kind == "admin" || s.canAccessAccount(p, v.AccountID)
}

func (s *Server) clusterMembership(instanceID string) string {
	if s.clusters == nil {
		return ""
	}
	s.clusters.Lock()
	defer s.clusters.Unlock()
	for _, item := range s.clusters.Items {
		for _, node := range item.Nodes {
			if node.InstanceID == instanceID {
				return item.Name
			}
		}
	}
	return ""
}

type networkConflict struct{ msg string }

func (e networkConflict) Error() string { return e.msg }

func statusForNetworkError(err error) int {
	var conflict networkConflict
	if errors.As(err, &conflict) {
		return http.StatusConflict
	}
	return http.StatusBadRequest
}

// pickInstanceIP validates a requested guest address inside v, or picks the
// first free one when requested is empty. selfID's current address counts as free.
func (s *Server) pickInstanceIP(v vpc, selfID, requested string, instances []store.Instance) (string, error) {
	others := make([]store.Instance, 0, len(instances))
	for _, inst := range instances {
		if inst.ID != selfID {
			others = append(others, inst)
		}
	}
	used := s.usedGuestIPs(others)
	skip := s.skipNets(v)
	block := mustCIDR(v.CIDR)
	if block == nil {
		return "", fmt.Errorf("VPC has an invalid CIDR")
	}
	if requested == "" {
		for _, ip := range vpcHostIPs(block, skip) {
			if !used[ip] {
				return ip, nil
			}
		}
		return "", networkConflict{"no free private address left in " + v.Name}
	}
	parsed := net.ParseIP(requested).To4()
	if parsed == nil {
		return "", fmt.Errorf("enter an IPv4 address such as 10.231.0.25")
	}
	ip := parsed.String()
	if !block.Contains(parsed) {
		return "", fmt.Errorf("%s is outside %s (%s)", ip, v.Name, v.CIDR)
	}
	if ip == vpcDefaultGW || parsed[3] < 2 || parsed.Equal(block.IP) || parsed.Equal(cidrLast(block)) {
		return "", fmt.Errorf("%s is reserved (network, gateway, broadcast, or .0/.1 address)", ip)
	}
	if ipInNets(ip, []*net.IPNet{mustCIDR(vpcManagedAppNet)}) {
		return "", fmt.Errorf("%s is in the managed-app range %s", ip, vpcManagedAppNet)
	}
	if ipInNets(ip, skip) {
		return "", fmt.Errorf("%s belongs to another VPC", ip)
	}
	if used[ip] {
		return "", networkConflict{ip + " is already used by another VPS or managed app"}
	}
	return ip, nil
}

const maxSecondaryIPs = 8

func sameIPs(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if strings.TrimSpace(a[i]) != b[i] {
			return false
		}
	}
	return true
}

// validSecondaryIPs checks extra addresses with the same rules as the primary.
func (s *Server) validSecondaryIPs(v vpc, selfID, primary string, requested []string, instances []store.Instance) ([]string, error) {
	if len(requested) > maxSecondaryIPs {
		return nil, fmt.Errorf("at most %d secondary private IPs per VPS", maxSecondaryIPs)
	}
	seen := map[string]bool{primary: true}
	out := make([]string, 0, len(requested))
	for _, raw := range requested {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		ip, err := s.pickInstanceIP(v, selfID, raw, instances)
		if err != nil {
			return nil, fmt.Errorf("secondary IP: %w", err)
		}
		if seen[ip] {
			return nil, fmt.Errorf("secondary IP %s is repeated or equals the primary IP", ip)
		}
		seen[ip] = true
		out = append(out, ip)
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}
