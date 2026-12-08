// Package sshgateway is the host-controlled SSH authentication gateway.
// Primary key/password auth → pending dashboard OTP challenge → keyboard-interactive
// OTP → LayerGuard write authorization → proxy to guest sshd.
// While Secure SSH Access is enabled, guest:22 is not DNATed, so clients cannot bypass OTP.
package sshgateway

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/clofix/filevps/worker/internal/engine/layerguard"
	"github.com/clofix/filevps/worker/pkg/proto"
	"golang.org/x/crypto/ssh"
)

// InstanceInfo is the minimum instance metadata the gateway needs.
type InstanceInfo struct {
	ID           string
	Spec         proto.InstanceSpec
	GuestPID     int
	PasswordHash string
}

// Lookup resolves a running instance by ID.
type Lookup func(id string) (InstanceInfo, bool)

// Manager runs per-instance SSH gateway listeners on published host SSH ports.
type Manager struct {
	StateDir   string
	Controller *controllerClient
	LayerGuard *layerguard.Guard
	Lookup     Lookup

	mu        sync.Mutex
	gateways  map[string]*instanceGateway
	hostSign  ssh.Signer
	active    map[string]string // remote session tracking: "instance/session" -> challenge
}

type instanceGateway struct {
	id       string
	info     InstanceInfo
	listener net.Listener
	stop     chan struct{}
}

// NewManager constructs a gateway manager with a persistent host key.
func NewManager(stateDir, controllerURL string, hc *http.Client, guard *layerguard.Guard, lookup Lookup) (*Manager, error) {
	signer, err := loadOrCreateHostKey(filepath.Join(stateDir, "ssh-gateway-hostkey"))
	if err != nil {
		return nil, err
	}
	return &Manager{
		StateDir:   stateDir,
		Controller: newControllerClient(controllerURL, hc),
		LayerGuard: guard,
		Lookup:     lookup,
		gateways:   map[string]*instanceGateway{},
		hostSign:   signer,
		active:     map[string]string{},
	}, nil
}

// Ensure starts or refreshes the gateway for an instance when Secure SSH is enabled.
// ConnectX is the preferred access path; set CLOFIX_SSH_GATEWAY=1 to keep the host SSH OTP gateway.
func (m *Manager) Ensure(info InstanceInfo) error {
	if strings.TrimSpace(os.Getenv("CLOFIX_SSH_GATEWAY")) != "1" {
		m.Stop(info.ID)
		return nil
	}
	if !proto.SSHSecureEnabled(info.Spec) || info.Spec.SSHPort <= 0 {
		m.Stop(info.ID)
		return nil
	}
	if info.Spec.SSHLoginBlocked != nil && *info.Spec.SSHLoginBlocked {
		m.Stop(info.ID)
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if g, ok := m.gateways[info.ID]; ok {
		g.info = info
		_, _ = m.ensureGatewayGuestKey(info)
		return nil
	}
	if _, err := m.ensureGatewayGuestKey(info); err != nil {
		return fmt.Errorf("gateway guest key: %w", err)
	}
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", info.Spec.SSHPort))
	if err != nil {
		return fmt.Errorf("ssh gateway listen :%d: %w", info.Spec.SSHPort, err)
	}
	g := &instanceGateway{id: info.ID, info: info, listener: ln, stop: make(chan struct{})}
	m.gateways[info.ID] = g
	go m.serve(g)
	log.Printf("ssh gateway: listening on :%d for %s", info.Spec.SSHPort, info.ID)
	return nil
}

// Stop closes the gateway listener for an instance.
func (m *Manager) Stop(instanceID string) {
	m.mu.Lock()
	g := m.gateways[instanceID]
	delete(m.gateways, instanceID)
	m.mu.Unlock()
	if g == nil {
		return
	}
	close(g.stop)
	_ = g.listener.Close()
}

// RevokeSession drops LayerGuard authorization for a session.
func (m *Manager) RevokeSession(instanceID, sessionID string) {
	info, ok := m.Lookup(instanceID)
	pid := 0
	if ok {
		pid = info.GuestPID
	}
	_ = m.LayerGuard.Revoke(instanceID, sessionID, pid)
}

func (m *Manager) serve(g *instanceGateway) {
	for {
		conn, err := g.listener.Accept()
		if err != nil {
			select {
			case <-g.stop:
				return
			default:
				if strings.Contains(strings.ToLower(err.Error()), "closed") {
					return
				}
				time.Sleep(50 * time.Millisecond)
				continue
			}
		}
		go m.handleConn(g, conn)
	}
}

type pendingAuth struct {
	challengeID string
	method      string
	keyFP       string
	username    string
	sourceIP    string
}

func (m *Manager) handleConn(g *instanceGateway, conn net.Conn) {
	defer conn.Close()
	info, ok := m.Lookup(g.id)
	if !ok {
		info = g.info
	}
	sourceIP, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	var pending pendingAuth

	config := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-CloFixGateway",
		MaxAuthTries:  6,
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if !pubkeyAuthorized(info.Spec.SSHAuthorizedKey, key) {
				return nil, fmt.Errorf("public key denied")
			}
			chal, err := m.Controller.createChallenge(info.ID, c.User(), sourceIP, ssh.FingerprintSHA256(key), "publickey")
			if err != nil {
				return nil, fmt.Errorf("challenge unavailable")
			}
			pending = pendingAuth{challengeID: chal.ChallengeID, method: "publickey", keyFP: ssh.FingerprintSHA256(key), username: c.User(), sourceIP: sourceIP}
			return nil, &ssh.PartialSuccessError{Next: ssh.ServerAuthCallbacks{
				KeyboardInteractiveCallback: m.otpCallback(&pending),
			}}
		},
		PasswordCallback: func(c ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			if !info.Spec.PasswordAuth {
				return nil, fmt.Errorf("password auth disabled")
			}
			if !passwordAcceptable(info, string(password)) {
				return nil, fmt.Errorf("password denied")
			}
			chal, err := m.Controller.createChallenge(info.ID, c.User(), sourceIP, "", "password")
			if err != nil {
				return nil, fmt.Errorf("challenge unavailable")
			}
			pending = pendingAuth{challengeID: chal.ChallengeID, method: "password", username: c.User(), sourceIP: sourceIP}
			return nil, &ssh.PartialSuccessError{Next: ssh.ServerAuthCallbacks{
				KeyboardInteractiveCallback: m.otpCallback(&pending),
			}}
		},
	}
	if info.Spec.SSHAuthorizedKey == "" {
		config.PublicKeyCallback = nil
	}
	if !info.Spec.PasswordAuth {
		config.PasswordCallback = nil
	}
	if config.PublicKeyCallback == nil && config.PasswordCallback == nil {
		return
	}
	config.AddHostKey(m.hostSign)

	serverConn, chans, reqs, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	defer serverConn.Close()
	go ssh.DiscardRequests(reqs)

	sessionID := serverConn.Permissions.Extensions["clofix-session-id"]
	if sessionID == "" {
		return
	}
	if err := m.LayerGuard.AuthorizeWriteLayer(info.ID, sessionID, info.GuestPID); err != nil {
		log.Printf("ssh gateway: layerguard authorize %s: %v", info.ID, err)
		return
	}
	defer m.LayerGuard.Revoke(info.ID, sessionID, info.GuestPID)

	touchStop := make(chan struct{})
	defer close(touchStop)
	go func() {
		t := time.NewTicker(2 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-touchStop:
				return
			case <-t.C:
				_ = m.Controller.touchSession(sessionID)
			}
		}
	}()

	guestAddr := net.JoinHostPort(info.Spec.IPAddress, "22")
	for newChannel := range chans {
		switch newChannel.ChannelType() {
		case "session":
			go m.proxySession(serverConn, newChannel, guestAddr, info, pending)
		case "direct-tcpip", "forwarded-tcpip", "x11", "auth-agent@openssh.com":
			_ = newChannel.Reject(ssh.Prohibited, "port/agent forwarding disabled by CloFix Secure SSH")
		default:
			_ = newChannel.Reject(ssh.UnknownChannelType, "unsupported channel")
		}
	}
}

func (m *Manager) otpCallback(pending *pendingAuth) func(ssh.ConnMetadata, ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
	return func(conn ssh.ConnMetadata, client ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
		if pending == nil || pending.challengeID == "" {
			return nil, fmt.Errorf("no pending challenge")
		}
		instruction := "Challenge ID: " + pending.challengeID + "\nGenerate OTP in Dashboard → Secure SSH, then enter it here."
		answers, err := client("CloFix Secure SSH", instruction, []string{"CloFix SSH OTP: "}, []bool{true})
		if err != nil {
			return nil, err
		}
		if len(answers) != 1 {
			return nil, fmt.Errorf("otp required")
		}
		otp := strings.TrimSpace(answers[0])
		ver, err := m.Controller.verifyOTP(pending.challengeID, otp)
		// Never log otp
		if err != nil {
			msg := err.Error()
			switch {
			case strings.Contains(msg, "otp_not_ready"):
				return nil, fmt.Errorf("generate OTP in dashboard for %s first", pending.challengeID)
			case strings.Contains(msg, "expired"):
				return nil, fmt.Errorf("Expired")
			case strings.Contains(msg, "Unauthorized"):
				return nil, fmt.Errorf("Unauthorized")
			default:
				return nil, fmt.Errorf("Unauthorized")
			}
		}
		return &ssh.Permissions{Extensions: map[string]string{
			"clofix-session-id":   ver.SessionID,
			"clofix-challenge-id": pending.challengeID,
			"clofix-write-layer":  ver.WriteLayer,
		}}, nil
	}
}

func (m *Manager) proxySession(serverConn *ssh.ServerConn, newChannel ssh.NewChannel, guestAddr string, info InstanceInfo, pending pendingAuth) {
	channel, requests, err := newChannel.Accept()
	if err != nil {
		return
	}
	defer channel.Close()

	if serverConn != nil && serverConn.Permissions != nil {
		sid := serverConn.Permissions.Extensions["clofix-session-id"]
		chal := serverConn.Permissions.Extensions["clofix-challenge-id"]
		if sid != "" {
			fmt.Fprintf(channel, "\r\nCloFix session ID: %s\r\n", sid)
			if chal != "" {
				fmt.Fprintf(channel, "CloFix challenge ID: %s\r\n", chal)
			}
			fmt.Fprintf(channel, "Admin write layer authorized. Logout or expiry revokes write access.\r\n\r\n")
		}
	}

	signer, err := m.ensureGatewayGuestKey(info)
	if err != nil {
		fmt.Fprintf(channel, "CloFix: gateway guest key unavailable\r\n")
		log.Printf("ssh gateway %s: guest key: %v", info.ID, err)
		return
	}
	clientConfig := &ssh.ClientConfig{
		User:            "root",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), // private bridge only
		Timeout:         20 * time.Second,
	}
	guest, err := ssh.Dial("tcp", guestAddr, clientConfig)
	if err != nil {
		// Re-inject pubkey and retry once (overlay/authorized_keys can lag after create).
		_, _ = m.ensureGatewayGuestKey(info)
		guest, err = ssh.Dial("tcp", guestAddr, clientConfig)
	}
	if err != nil {
		fmt.Fprintf(channel, "CloFix: guest SSH unavailable\r\n")
		log.Printf("ssh gateway %s: dial %s: %v", info.ID, guestAddr, err)
		return
	}
	defer guest.Close()

	guestCh, guestReqs, err := guest.OpenChannel("session", nil)
	if err != nil {
		fmt.Fprintf(channel, "CloFix: cannot open guest session\r\n")
		return
	}
	defer guestCh.Close()
	go func() {
		for req := range guestReqs {
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		}
	}()

	go func() {
		for req := range requests {
			ok, err := guestCh.SendRequest(req.Type, req.WantReply, req.Payload)
			if req.WantReply {
				if err != nil {
					_ = req.Reply(false, nil)
					continue
				}
				_ = req.Reply(ok, nil)
			}
		}
	}()

	done := make(chan struct{}, 2)
	go func() { io.Copy(guestCh, channel); done <- struct{}{} }()
	go func() { io.Copy(channel, guestCh); done <- struct{}{} }()
	<-done
	_ = pending // retained for future audit hooks
	_ = serverConn
}

func pubkeyAuthorized(authorized string, key ssh.PublicKey) bool {
	authorized = strings.TrimSpace(authorized)
	if authorized == "" {
		return false
	}
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(authorized))
	if err != nil {
		return false
	}
	return subtleConstantTimeKeyEqual(parsed, key)
}

func subtleConstantTimeKeyEqual(a, b ssh.PublicKey) bool {
	ab, bb := a.Marshal(), b.Marshal()
	if len(ab) != len(bb) {
		return false
	}
	var v byte
	for i := range ab {
		v |= ab[i] ^ bb[i]
	}
	return v == 0
}

func passwordAcceptable(info InstanceInfo, password string) bool {
	if password == "" || len(password) > 128 {
		return false
	}
	// Prefer verifying against the guest by attempting a short dial when hash unknown.
	// When PasswordHash is set (sha512_crypt from shadow), compare via ssh dial fallback.
	cfg := &ssh.ClientConfig{
		User:            "root",
		Auth:            []ssh.AuthMethod{ssh.Password(password)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         8 * time.Second,
	}
	addr := net.JoinHostPort(info.Spec.IPAddress, "22")
	c, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func (m *Manager) ensureGatewayGuestKey(info InstanceInfo) (ssh.Signer, error) {
	dir := filepath.Join(m.StateDir, "instances", info.ID, "ssh-gateway")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	keyPath := filepath.Join(dir, "id_ed25519")
	pubPath := filepath.Join(dir, "id_ed25519.pub")
	var signer ssh.Signer
	if raw, err := os.ReadFile(keyPath); err == nil {
		signer, err = ssh.ParsePrivateKey(raw)
		if err != nil {
			signer = nil
		}
	}
	if signer == nil {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		signer, err = ssh.NewSignerFromKey(priv)
		if err != nil {
			return nil, err
		}
		block, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return nil, err
		}
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: block})
		if err := os.WriteFile(keyPath, pemBytes, 0o600); err != nil {
			return nil, err
		}
	}
	pub := ssh.MarshalAuthorizedKey(signer.PublicKey())
	_ = os.WriteFile(pubPath, pub, 0o644)
	// Always re-inject: existing key files previously skipped this and left guest unreachable.
	if err := appendAuthorizedKey(filepath.Join(m.StateDir, "instances", info.ID), string(pub)); err != nil {
		log.Printf("ssh gateway %s: inject authorized_keys: %v", info.ID, err)
	}
	return signer, nil
}

func appendAuthorizedKey(instanceDir, pubLine string) error {
	candidates := []string{
		filepath.Join(instanceDir, "rootfs-mount", "root", ".ssh", "authorized_keys"),
		filepath.Join(instanceDir, "layer", "upper", "root", ".ssh", "authorized_keys"),
		filepath.Join(instanceDir, "upper", "root", ".ssh", "authorized_keys"),
	}
	pubLine = strings.TrimSpace(pubLine)
	var last error
	wrote := false
	for _, path := range candidates {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			last = err
			continue
		}
		existing, _ := os.ReadFile(path)
		if strings.Contains(string(existing), pubLine) {
			wrote = true
			continue
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			last = err
			continue
		}
		if _, err := f.WriteString(pubLine + "\n"); err != nil {
			_ = f.Close()
			last = err
			continue
		}
		_ = f.Close()
		wrote = true
	}
	if wrote {
		return nil
	}
	if last != nil {
		return last
	}
	return fmt.Errorf("authorized_keys path unavailable")
}

func loadOrCreateHostKey(path string) (ssh.Signer, error) {
	if raw, err := os.ReadFile(path); err == nil {
		return ssh.ParsePrivateKey(raw)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	block, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: block})
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(priv)
}

// Keep unused import happy when building on platforms without copy paths used.
var _ = io.Discard
