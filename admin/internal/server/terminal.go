package server

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/clofix/connectx/sshtunnel"
	"github.com/clofix/filevps/admin/internal/store"
	"github.com/clofix/filevps/worker/pkg/proto"
	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
)

var terminalUpgrader = websocket.Upgrader{
	ReadBufferSize:  8192,
	WriteBufferSize: 8192,
	CheckOrigin: func(r *http.Request) bool {
		// Same-origin admin UI only; cookie session already required.
		return true
	},
}

type terminalAuthMsg struct {
	Method     string `json:"method"` // password | pem
	Password   string `json:"password,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
	Cols       int    `json:"cols"`
	Rows       int    `json:"rows"`
}

type terminalControlMsg struct {
	Type string `json:"type"`
	Cols int    `json:"cols,omitempty"`
	Rows int    `json:"rows,omitempty"`
	Msg  string `json:"message,omitempty"`
}

func (s *Server) instanceTerminal(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	p := principalFrom(r)
	if p.Role == "Read Only" || !hasIAMPermission(p, "instances:manage") {
		fail(w, http.StatusForbidden, "permission denied: instances:manage")
		return
	}
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "instance not found")
		return
	}
	if p.Kind != "admin" && inst.AccountID != "" && !s.canAccessAccount(p, inst.AccountID) {
		fail(w, http.StatusForbidden, "instance belongs to another account")
		return
	}
	if inst.State != proto.StateRunning {
		fail(w, http.StatusConflict, "VPS must be running")
		return
	}
	// Protection Mode blocks direct shells unless Secure SSH / ConnectX OTP path is on.
	if protectionEnabled(inst.Spec) && !sshSecureEnabled(inst.Spec) {
		fail(w, http.StatusConflict, "disable Protection Mode before opening a shell")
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

	if inst.Spec.SSHLoginBlocked != nil && *inst.Spec.SSHLoginBlocked {
		writeTerminalJSON(conn, terminalControlMsg{Type: "error", Msg: "shell access is blocked for this VPS (Security → Shell Access Block)"})
		return
	}

	method := strings.ToLower(strings.TrimSpace(auth.Method))
	if method == "" || method == "password" || method == "pam" {
		if err := s.terminalPasswordShell(r, conn, inst, auth); err != nil {
			writeTerminalJSON(conn, terminalControlMsg{Type: "error", Msg: err.Error()})
		}
		return
	}

	// Legacy PEM → host SSH path (requires published SSH port / gateway).
	if inst.Spec.SSHPort <= 0 {
		writeTerminalJSON(conn, terminalControlMsg{Type: "error", Msg: "use root password login (SSH port not available)"})
		return
	}
	clientConfig, err := s.buildSSHClientConfig(auth, inst, p)
	if err != nil {
		writeTerminalJSON(conn, terminalControlMsg{Type: "error", Msg: err.Error()})
		return
	}
	addr := net.JoinHostPort(s.sshWorkerHost(inst.WorkerID), fmt.Sprintf("%d", inst.Spec.SSHPort))
	sshConn, err := ssh.Dial("tcp", addr, clientConfig)
	if err != nil {
		writeTerminalJSON(conn, terminalControlMsg{Type: "error", Msg: mapSSHDialError(err, auth)})
		return
	}
	defer sshConn.Close()

	session, err := sshConn.NewSession()
	if err != nil {
		writeTerminalJSON(conn, terminalControlMsg{Type: "error", Msg: "SSH session failed: " + err.Error()})
		return
	}
	defer session.Close()

	stdin, err := session.StdinPipe()
	if err != nil {
		writeTerminalJSON(conn, terminalControlMsg{Type: "error", Msg: "stdin pipe failed"})
		return
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		writeTerminalJSON(conn, terminalControlMsg{Type: "error", Msg: "stdout pipe failed"})
		return
	}
	stderr, err := session.StderrPipe()
	if err != nil {
		writeTerminalJSON(conn, terminalControlMsg{Type: "error", Msg: "stderr pipe failed"})
		return
	}
	modes := ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
	if err := session.RequestPty("xterm-256color", auth.Rows, auth.Cols, modes); err != nil {
		writeTerminalJSON(conn, terminalControlMsg{Type: "error", Msg: "PTY request failed: " + err.Error()})
		return
	}
	if err := session.Shell(); err != nil {
		writeTerminalJSON(conn, terminalControlMsg{Type: "error", Msg: "shell start failed: " + err.Error()})
		return
	}
	writeTerminalJSON(conn, terminalControlMsg{Type: "ready"})
	s.audit(r, "instance.terminal", id, "shell opened", nil)

	done := make(chan struct{})
	go func() {
		defer close(done)
		copySSHToWS(conn, io.MultiReader(stdout, stderr))
	}()
	go func() {
		copyWSToSSH(conn, stdin, session)
		_ = stdin.Close()
	}()
	<-done
	_ = session.Wait()
}

// terminalPasswordShell verifies the guest root password then attaches via ConnectX relay/nsenter.
func (s *Server) terminalPasswordShell(r *http.Request, conn *websocket.Conn, inst store.Instance, auth terminalAuthMsg) error {
	pw := strings.TrimSpace(auth.Password)
	if len(pw) < 8 {
		return fmt.Errorf("enter the root password (min 8 characters)")
	}
	if inst.WorkerID == "" {
		return fmt.Errorf("VPS has no worker")
	}
	if err := s.verifyGuestRootPassword(r, inst, pw); err != nil {
		return err
	}

	relayURL := strings.TrimRight(envOr("CLOFIX_RELAY_URL_INTERNAL", envOr("CLOFIX_RELAY_URL", "http://host.docker.internal:8091")), "/")
	relaySID, err := createRelaySession(relayURL)
	if err != nil {
		return fmt.Errorf("relay unavailable (%v). Is clofix-relay running on :8091?", err)
	}
	workerRelay := envOr("CLOFIX_RELAY_URL_INTERNAL", "http://host.docker.internal:8091")
	workerSSH := connectXRelaySSHInternal()
	hostKey := connectXHostKey()
	spec := inst.Spec
	_ = s.Store.QueueOp(inst.WorkerID, proto.Operation{
		ID:     inst.ID + "/" + proto.ActionConnectXAttach + "/" + randHex(4),
		Action: proto.ActionConnectXAttach, InstanceID: inst.ID, Spec: &spec,
		ConnectXRelayURL: workerRelay, ConnectXRelaySID: relaySID,
		ConnectXRelaySSH: workerSSH, ConnectXHostKey: hostKey, ConnectXUsername: "root",
		Username: "root",
	})

	sshAddr := connectXRelaySSHInternal()
	if hostKey == "" {
		return fmt.Errorf("relay host key unavailable; is clofix-relay up on :8091?")
	}
	sshClient, sshSess, stream, err := sshtunnel.DialSession(sshAddr, sshtunnel.UserClient, relaySID, hostKey)
	if err != nil {
		return fmt.Errorf("relay ssh attach: %v", err)
	}
	defer func() {
		_ = stream.Close()
		_ = sshSess.Close()
		_ = sshClient.Close()
	}()

	writeTerminalJSON(conn, terminalControlMsg{Type: "ready", Msg: "password"})
	s.audit(r, "instance.terminal", inst.ID, "password shell opened", nil)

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
	return nil
}

func (s *Server) verifyGuestRootPassword(r *http.Request, inst store.Instance, password string) error {
	return s.verifyGuestUserPassword(r, inst, "root", password)
}

func (s *Server) verifyGuestUserPassword(r *http.Request, inst store.Instance, username, password string) error {
	username = strings.TrimSpace(username)
	if username == "" {
		username = "root"
	}
	opID := "vpasswd/" + randHex(12)
	resultCh := make(chan proto.OpResult, 1)
	s.volumeFileMu.Lock()
	s.volumeFileWait[opID] = volumeFileWaiter{workerID: inst.WorkerID, result: resultCh}
	s.volumeFileMu.Unlock()
	op := proto.Operation{
		ID: opID, Action: proto.ActionVerifyRootPassword, InstanceID: inst.ID,
		Username: username, RootPassword: password,
	}
	if err := s.Store.QueueOp(inst.WorkerID, op); err != nil {
		s.volumeFileMu.Lock()
		delete(s.volumeFileWait, opID)
		s.volumeFileMu.Unlock()
		return guestCheckUnavailable("could not queue password check")
	}
	select {
	case result := <-resultCh:
		if !result.OK {
			if result.Error == "" {
				return fmt.Errorf("invalid username or password")
			}
			return fmt.Errorf("%s", result.Error)
		}
		return nil
	case <-time.After(20 * time.Second):
		s.volumeFileMu.Lock()
		delete(s.volumeFileWait, opID)
		s.volumeFileMu.Unlock()
		return guestCheckUnavailable("password check timed out; try again")
	case <-r.Context().Done():
		s.volumeFileMu.Lock()
		delete(s.volumeFileWait, opID)
		s.volumeFileMu.Unlock()
		return guestCheckUnavailable("request cancelled")
	}
}

// guestCheckUnavailable marks a password check that never reached a verdict
// (queue, timeout, cancel), so callers do not count it as a wrong password.
type guestCheckUnavailable string

func (e guestCheckUnavailable) Error() string { return string(e) }

func createRelaySession(relayURL string) (string, error) {
	resp, err := http.Post(relayURL+"/v1/relay/sessions", "application/json", strings.NewReader("{}"))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return "", fmt.Errorf("HTTP %d %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out struct {
		SessionID string `json:"session_id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.SessionID == "" {
		return "", fmt.Errorf("bad relay response")
	}
	return out.SessionID, nil
}

func upgradeRelayClient(relayURL, sessionID string) (net.Conn, *bufio.Reader, error) {
	u := strings.TrimPrefix(strings.TrimPrefix(relayURL, "https://"), "http://")
	host := u
	if i := strings.Index(u, "/"); i >= 0 {
		host = u[:i]
	}
	if !strings.Contains(host, ":") {
		host += ":80"
	}
	c, err := net.DialTimeout("tcp", host, 15*time.Second)
	if err != nil {
		return nil, nil, err
	}
	path := "/v1/relay/sessions/" + sessionID + "/client"
	_, err = fmt.Fprintf(c, "POST %s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: clofix-relay\r\nContent-Length: 0\r\n\r\n", path, host)
	if err != nil {
		_ = c.Close()
		return nil, nil, err
	}
	br := bufio.NewReader(c)
	status, err := br.ReadString('\n')
	if err != nil {
		_ = c.Close()
		return nil, nil, err
	}
	if !strings.Contains(status, "101") {
		rest, _ := io.ReadAll(io.LimitReader(br, 512))
		_ = c.Close()
		return nil, nil, fmt.Errorf("%s %s", strings.TrimSpace(status), string(rest))
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			_ = c.Close()
			return nil, nil, err
		}
		if line == "\r\n" {
			break
		}
	}
	return c, br, nil
}

func copyWSToWriter(conn *websocket.Conn, w io.Writer) {
	for {
		msgType, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		if msgType == websocket.TextMessage {
			var ctrl terminalControlMsg
			if json.Unmarshal(data, &ctrl) == nil && ctrl.Type == "resize" {
				continue
			}
		}
		if len(data) == 0 {
			continue
		}
		if _, err := w.Write(data); err != nil {
			return
		}
	}
}

func readTerminalAuth(conn *websocket.Conn) (terminalAuthMsg, error) {
	// Skip early resize/noise frames that the xterm FitAddon may send before auth.
	for i := 0; i < 8; i++ {
		_, raw, err := conn.ReadMessage()
		if err != nil {
			return terminalAuthMsg{}, fmt.Errorf("auth message missing")
		}
		var auth terminalAuthMsg
		if err := json.Unmarshal(raw, &auth); err != nil {
			return terminalAuthMsg{}, fmt.Errorf("invalid auth payload")
		}
		if strings.TrimSpace(auth.Method) == "" {
			continue
		}
		return auth, nil
	}
	return terminalAuthMsg{}, fmt.Errorf("auth message missing")
}

func (s *Server) buildSSHClientConfig(auth terminalAuthMsg, inst store.Instance, p iamPrincipal) (*ssh.ClientConfig, error) {
	spec := inst.Spec
	method := strings.ToLower(strings.TrimSpace(auth.Method))
	cfg := &ssh.ClientConfig{
		User:            "root",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         20 * time.Second,
	}
	otpInteractive := s.sshOTPKeyboardInteractive(inst, p, auth.Password)
	switch method {
	case "password", "pam":
		if !spec.PasswordAuth {
			return nil, fmt.Errorf("this VPS is PEM/publickey-only; switch Terminal to PEM key (PAM password is disabled)")
		}
		if strings.TrimSpace(auth.Password) == "" {
			return nil, fmt.Errorf("password is required for PAM login")
		}
		pw := auth.Password
		// With Secure SSH, password is first factor; keyboard-interactive completes OTP.
		cfg.Auth = []ssh.AuthMethod{
			ssh.Password(pw),
			ssh.KeyboardInteractive(otpInteractive),
		}
	case "pem", "key":
		if strings.TrimSpace(spec.SSHAuthorizedKey) == "" && !spec.PasswordAuth {
			return nil, fmt.Errorf("this VPS has no SSH authorized key installed")
		}
		key := normalizeSSHPEM(auth.PrivateKey)
		if key == "" {
			return nil, fmt.Errorf("private PEM key is required")
		}
		if looksLikeSSHPublicKey(key) {
			return nil, fmt.Errorf("paste the private PEM key (-----BEGIN … PRIVATE KEY-----), not the public ssh-ed25519 line")
		}
		signer, err := parseSSHPrivateKey(key)
		if err != nil {
			return nil, fmt.Errorf("invalid private key: %w", err)
		}
		if authorized := strings.TrimSpace(spec.SSHAuthorizedKey); authorized != "" {
			if !sshSignerMatchesAuthorizedKey(signer, authorized) {
				return nil, fmt.Errorf("this private key does not match the VPS authorized_keys; use the PEM downloaded when the VPS was created")
			}
		}
		cfg.Auth = []ssh.AuthMethod{ssh.PublicKeys(signer), ssh.KeyboardInteractive(otpInteractive)}
	default:
		return nil, fmt.Errorf("method must be password or pem")
	}
	return cfg, nil
}

// sshOTPKeyboardInteractive answers CloFix Secure SSH OTP prompts by generating
// a dashboard OTP for the pending challenge (admin already authenticated + MFA).
func (s *Server) sshOTPKeyboardInteractive(inst store.Instance, p iamPrincipal, fallback string) func(string, string, []string, []bool) ([]string, error) {
	return func(name, instruction string, questions []string, _ []bool) ([]string, error) {
		ans := make([]string, len(questions))
		for i, q := range questions {
			joined := strings.ToUpper(q + " " + instruction + " " + name)
			if sshSecureEnabled(inst.Spec) && (strings.Contains(joined, "OTP") || strings.Contains(joined, "CHALLENGE ID")) {
				chalID := extractSSHChallengeID(instruction + "\n" + name + "\n" + q)
				if chalID == "" {
					pending, err := s.sshSecure().Repo.ListChallenges(inst.ID, []string{"pending", "otp_ready"}, 1)
					if err != nil || len(pending) == 0 {
						return nil, fmt.Errorf("no pending SSH challenge for OTP")
					}
					chalID = pending[0].ID
				}
				code, _, err := s.sshSecure().GenerateOTP(chalID, p.UserID, inst.AccountID, inst.ID)
				if err != nil {
					return nil, fmt.Errorf("SSH OTP: %w", err)
				}
				ans[i] = code
				continue
			}
			ans[i] = fallback
		}
		return ans, nil
	}
}

func extractSSHChallengeID(text string) string {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if i := strings.Index(strings.ToLower(line), "challenge id:"); i >= 0 {
			id := strings.TrimSpace(line[i+len("challenge id:"):])
			if strings.HasPrefix(id, "ssch-") {
				return strings.Fields(id)[0]
			}
		}
		if strings.HasPrefix(line, "ssch-") {
			return strings.Fields(line)[0]
		}
	}
	return ""
}

func mapSSHDialError(err error, auth terminalAuthMsg) string {
	msg := err.Error()
	method := strings.ToLower(strings.TrimSpace(auth.Method))
	switch {
	case strings.Contains(msg, "attempted methods [none]") && !strings.Contains(msg, "publickey") && !strings.Contains(msg, "password"):
		if method == "password" || method == "pam" {
			return "SSH connect failed: PAM/password is not offered by this VPS (publickey-only). Switch Terminal to PEM key."
		}
		return "SSH connect failed: no mutual auth method (server is publickey-only). Use the matching private PEM."
	case strings.Contains(msg, "publickey"):
		return "SSH connect failed: publickey rejected. Use the private PEM that matches this VPS authorized_keys."
	case strings.Contains(msg, "password") || strings.Contains(msg, "keyboard-interactive"):
		return "SSH connect failed: password rejected. Re-enter the root password from Access (wait a few seconds after updating it), or use PEM."
	default:
		return "SSH connect failed: " + msg
	}
}

func normalizeSSHPEM(pemBytes string) string {
	key := strings.ReplaceAll(pemBytes, "\r\n", "\n")
	key = strings.ReplaceAll(key, "\r", "\n")
	key = strings.TrimSpace(key)
	// Strip UTF-8 BOM from browser file picks / editors.
	key = strings.TrimPrefix(key, "\ufeff")
	return strings.TrimSpace(key)
}

func looksLikeSSHPublicKey(s string) bool {
	line := strings.TrimSpace(strings.Split(s, "\n")[0])
	for _, p := range []string{"ssh-ed25519 ", "ssh-rsa ", "ecdsa-sha2-", "sk-ssh-ed25519@", "sk-ecdsa-sha2-"} {
		if strings.HasPrefix(line, p) {
			return true
		}
	}
	return false
}

func sshSignerMatchesAuthorizedKey(signer ssh.Signer, authorized string) bool {
	want := strings.Fields(strings.TrimSpace(authorized))
	if len(want) < 2 {
		return true
	}
	got := strings.Fields(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))))
	if len(got) < 2 {
		return false
	}
	return got[0] == want[0] && got[1] == want[1]
}

func parseSSHPrivateKey(pemBytes string) (ssh.Signer, error) {
	key := []byte(pemBytes)
	signer, err := ssh.ParsePrivateKey(key)
	if err == nil {
		return signer, nil
	}
	// Reject passphrase-protected keys for the browser console (no interactive prompt).
	if _, ok := err.(*ssh.PassphraseMissingError); ok {
		return nil, fmt.Errorf("encrypted PEM keys are not supported in the web terminal; use an unencrypted key or PAM password")
	}
	return nil, err
}

func (s *Server) sshWorkerHost(workerID string) string {
	if h := strings.TrimSpace(os.Getenv("CLOFIX_SSH_WORKER_HOST")); h != "" {
		return h
	}
	if h := strings.TrimSpace(os.Getenv("CLOFIX_LB_WORKER_HOST")); h != "" {
		return h
	}
	if wk, err := s.Store.GetWorker(workerID); err == nil {
		if host := strings.TrimSpace(wk.Hostname); host != "" && host != "localhost" {
			return host
		}
	}
	return "127.0.0.1"
}

func writeTerminalJSON(conn *websocket.Conn, msg terminalControlMsg) {
	b, _ := json.Marshal(msg)
	_ = conn.WriteMessage(websocket.TextMessage, b)
}

func copySSHToWS(conn *websocket.Conn, r io.Reader) {
	buf := make([]byte, 32*1024)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if werr := conn.WriteMessage(websocket.BinaryMessage, buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func copyWSToSSH(conn *websocket.Conn, w io.Writer, session *ssh.Session) {
	for {
		msgType, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		if msgType == websocket.TextMessage {
			var ctrl terminalControlMsg
			if json.Unmarshal(data, &ctrl) == nil && ctrl.Type == "resize" {
				cols, rows := ctrl.Cols, ctrl.Rows
				if cols < 20 {
					cols = 80
				}
				if rows < 5 {
					rows = 24
				}
				_ = session.WindowChange(rows, cols)
				continue
			}
		}
		if len(data) == 0 {
			continue
		}
		if _, err := w.Write(data); err != nil {
			return
		}
	}
}

func protectionEnabled(spec proto.InstanceSpec) bool {
	return spec.ProtectionMode == nil || *spec.ProtectionMode
}
