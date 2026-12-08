package server

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/clofix/connectx/sshtunnel"
	"github.com/clofix/filevps/worker/pkg/proto"
)

func (s *Server) kubernetesClusterTerminal(w http.ResponseWriter, r *http.Request) {
	cluster, ok := s.loadKubernetesCluster(w, r)
	if !ok {
		return
	}
	p := principalFrom(r)
	if p.Role == "Read Only" || !hasIAMPermission(p, "kubernetes:manage") {
		fail(w, http.StatusForbidden, "permission denied: kubernetes:manage")
		return
	}
	if !kubernetesClusterReady(cluster) {
		fail(w, http.StatusConflict, "cluster must be running before opening a terminal")
		return
	}
	control, ok := kubernetesControlNode(cluster)
	if !ok || strings.TrimSpace(control.WorkerID) == "" {
		fail(w, http.StatusConflict, "control plane worker is missing")
		return
	}

	conn, err := terminalUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()

	_ = conn.SetReadDeadline(time.Now().Add(45 * time.Second))
	auth, err := readTerminalAuth(conn)
	if err != nil {
		writeTerminalJSON(conn, terminalControlMsg{Type: "error", Msg: err.Error()})
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	if auth.Cols < 20 {
		auth.Cols = 80
	}
	if auth.Rows < 5 {
		auth.Rows = 24
	}

	relayURL := strings.TrimRight(envOr("CLOFIX_RELAY_URL_INTERNAL", envOr("CLOFIX_RELAY_URL", "http://host.docker.internal:8091")), "/")
	relaySID, err := createRelaySession(relayURL)
	if err != nil {
		writeTerminalJSON(conn, terminalControlMsg{Type: "error", Msg: fmt.Sprintf("relay unavailable (%v). Is clofix-relay running on :8091?", err)})
		return
	}
	workerRelay := envOr("CLOFIX_RELAY_URL_INTERNAL", "http://host.docker.internal:8091")
	workerSSH := connectXRelaySSHInternal()
	hostKey := connectXHostKey()
	if hostKey == "" {
		writeTerminalJSON(conn, terminalControlMsg{Type: "error", Msg: "relay host key unavailable; is clofix-relay up on :8091?"})
		return
	}
	if err := s.Store.QueueOp(control.WorkerID, proto.Operation{
		ID:               "cks-shell/" + cluster.ID + "/" + randHex(4),
		Action:           proto.ActionCKSShell,
		InstanceID:       cluster.ID,
		Username:         cluster.Name,
		ConnectXRelayURL: workerRelay,
		ConnectXRelaySID: relaySID,
		ConnectXRelaySSH: workerSSH,
		ConnectXHostKey:  hostKey,
	}); err != nil {
		writeTerminalJSON(conn, terminalControlMsg{Type: "error", Msg: "could not queue CKS shell on worker"})
		return
	}

	sshClient, sshSess, stream, err := sshtunnel.DialSession(workerSSH, sshtunnel.UserClient, relaySID, hostKey)
	if err != nil {
		writeTerminalJSON(conn, terminalControlMsg{Type: "error", Msg: "relay ssh attach: " + err.Error()})
		return
	}
	defer func() {
		_ = stream.Close()
		_ = sshSess.Close()
		_ = sshClient.Close()
	}()

	writeTerminalJSON(conn, terminalControlMsg{Type: "ready", Msg: "cks"})
	s.auditAccount(r, cluster.Owner, "kubernetes.terminal", cluster.ID, "shell opened", nil)

	done := make(chan struct{})
	go func() {
		defer close(done)
		copySSHToWS(conn, stream)
	}()
	go func() {
		copyWSToWriter(conn, stream)
		_ = stream.Close()
	}()
	<-done
}
