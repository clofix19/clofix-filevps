package lifecycle

import (
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/creack/pty"
	"golang.org/x/crypto/ssh"
)

// ConnectXAttach bridges a relay SSH session into the VPS guest shell (nsenter + PTY).
// Pairing tokens never reach the worker — only a post-OTP relay session id.
// username is a real guest account verified by Admin before attach.
func (e *Engine) ConnectXAttach(instanceID, relayURL, relaySSH, hostKeyB64, relaySessionID, username string) error {
	m, err := e.get(instanceID)
	if err != nil {
		return err
	}
	if m.Pid <= 0 || !e.CG.Alive(instanceID) {
		return fmt.Errorf("instance not running")
	}
	relaySessionID = strings.TrimSpace(relaySessionID)
	username = strings.TrimSpace(username)
	if username == "" {
		username = "root"
	}
	if !validGuestUsername(username) {
		return fmt.Errorf("invalid username")
	}
	if relaySessionID == "" {
		return fmt.Errorf("relay session id required")
	}

	uid, gid, home, shellPath, err := e.guestPasswdEntry(instanceID, m, username)
	if err != nil {
		return fmt.Errorf("guest user: %w", err)
	}

	sshAddr := strings.TrimSpace(relaySSH)
	if sshAddr == "" {
		sshAddr = strings.TrimSpace(os.Getenv("CLOFIX_RELAY_SSH"))
	}
	if sshAddr == "" {
		sshAddr = relaySSHFromHTTP(relayURL)
	}
	if hostKeyB64 == "" {
		hostKeyB64 = strings.TrimSpace(os.Getenv("CLOFIX_RELAY_HOST_KEY"))
	}
	stream, closer, err := connectXDialSSH(sshAddr, hostKeyB64, relaySessionID)
	if err != nil {
		return err
	}
	defer closer()

	host := strings.TrimSpace(m.Spec.Hostname)
	if host == "" {
		host = instanceID
	}
	safeUser := strings.ReplaceAll(username, "'", "")
	safeHome := strings.ReplaceAll(home, "'", "")
	safeShell := strings.ReplaceAll(shellPath, "'", "")
	if safeShell == "" {
		safeShell = "/bin/bash"
	}
	prompt := "#"
	if uid != 0 {
		prompt = "$"
	}
	shell := fmt.Sprintf(`cd '%s' 2>/dev/null || cd /; export HOME='%s' USER='%s' LOGNAME='%s' SHELL='%s'; export PS1='%s@%s:\w%s '; exec '%s' -il`,
		safeHome, safeHome, safeUser, safeUser, safeShell, safeUser, strings.ReplaceAll(host, "'", ""), prompt, safeShell)
	args := []string{"-t", strconv.Itoa(m.Pid)}
	if e.Cfg.UserNS {
		args = append(args, "--user", "--setuid", strconv.Itoa(uid), "--setgid", strconv.Itoa(gid))
	}
	args = append(args, "--mount", "--uts", "--ipc", "--net", "--pid", "--", "/bin/bash", "-lc", shell)
	cmd := exec.Command("nsenter", args...)
	cgf, err := e.CG.Open(instanceID)
	if err != nil {
		return fmt.Errorf("guest cgroup: %w", err)
	}
	defer cgf.Close()
	// Terminal work must count against the VPS RAM/CPU limits (and its cpuset for nproc).
	cmd.SysProcAttr = &syscall.SysProcAttr{CgroupFD: int(cgf.Fd()), UseCgroupFD: true}
	cmd.Env = []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=" + home,
		"USER=" + username,
		"LOGNAME=" + username,
		"TERM=xterm-256color",
		"LANG=C.UTF-8",
	}
	ptmx, err := pty.Start(cmd)
	if err != nil {
		return fmt.Errorf("guest pty: %w", err)
	}
	defer ptmx.Close()
	_ = pty.Setsize(ptmx, &pty.Winsize{Rows: 40, Cols: 120})

	errCh := make(chan error, 2)
	go func() {
		_, copyErr := io.Copy(ptmx, stream)
		_ = ptmx.Close()
		_ = stream.Close()
		errCh <- copyErr
	}()
	go func() {
		_, copyErr := io.Copy(stream, ptmx)
		_ = ptmx.Close()
		_ = stream.Close()
		errCh <- copyErr
	}()
	<-errCh
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	_ = cmd.Wait()
	return nil
}

func relaySSHFromHTTP(relayURL string) string {
	relayURL = strings.TrimSpace(relayURL)
	relayURL = strings.TrimPrefix(relayURL, "http://")
	relayURL = strings.TrimPrefix(relayURL, "https://")
	relayURL = strings.TrimRight(relayURL, "/")
	host := relayURL
	if h, _, err := net.SplitHostPort(relayURL); err == nil {
		host = h
	} else if i := strings.IndexByte(relayURL, '/'); i >= 0 {
		host = relayURL[:i]
	}
	host = strings.TrimSuffix(host, ":8091")
	if host == "" {
		host = "host.docker.internal"
	}
	// Worker in Docker reaches host-published SSH data plane.
	if host == "127.0.0.1" || host == "localhost" {
		host = "host.docker.internal"
	}
	return net.JoinHostPort(host, "8091")
}

func connectXDialSSH(addr, hostKeyB64, sessionID string) (io.ReadWriteCloser, func(), error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil, nil, fmt.Errorf("relay ssh address required")
	}
	if !strings.Contains(addr, ":") {
		addr = net.JoinHostPort(addr, "8091")
	}
	pk, err := parseSSHHostKey(hostKeyB64)
	if err != nil {
		return nil, nil, fmt.Errorf("host key: %w", err)
	}
	want := pk.Marshal()
	cfg := &ssh.ClientConfig{
		User: "agent",
		Auth: []ssh.AuthMethod{ssh.Password(sessionID)},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if subtle.ConstantTimeCompare(key.Marshal(), want) != 1 {
				return fmt.Errorf("connectx host key mismatch (got %s)", ssh.FingerprintSHA256(key))
			}
			return nil
		},
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
		Timeout:           20 * time.Second,
		Config: ssh.Config{
			KeyExchanges: []string{"curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256"},
			Ciphers:      []string{"chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "aes128-gcm@openssh.com"},
			MACs:         []string{"hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha2-256"},
		},
	}
	client, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		return nil, nil, err
	}
	sess, err := client.NewSession()
	if err != nil {
		_ = client.Close()
		return nil, nil, err
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, nil, err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, nil, err
	}
	if err := sess.Shell(); err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, nil, err
	}
	stream := &sshBridge{r: stdout, w: stdin}
	closer := func() {
		_ = stream.Close()
		_ = sess.Close()
		_ = client.Close()
	}
	return stream, closer, nil
}

func parseSSHHostKey(s string) (ssh.PublicKey, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("empty host key")
	}
	if strings.HasPrefix(s, "ssh-") {
		pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s))
		return pk, err
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	return ssh.ParsePublicKey(raw)
}

type sshBridge struct {
	r io.Reader
	w io.WriteCloser
}

func (b *sshBridge) Read(p []byte) (int, error)  { return b.r.Read(p) }
func (b *sshBridge) Write(p []byte) (int, error) { return b.w.Write(p) }
func (b *sshBridge) Close() error                { return b.w.Close() }
