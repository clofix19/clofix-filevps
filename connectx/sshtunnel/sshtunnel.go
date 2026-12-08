// Package sshtunnel provides modern SSH configs and host-key helpers for ConnectX relay.
package sshtunnel

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	UserClient = "client"
	UserAgent  = "agent"
)

// DefaultHostKeyPath is the preferred on-disk Ed25519 host key for clofix-relay.
func DefaultHostKeyPath() string {
	if p := strings.TrimSpace(os.Getenv("CLOFIX_RELAY_HOST_KEY")); p != "" {
		return p
	}
	if home := strings.TrimSpace(os.Getenv("HOME")); home != "" {
		return filepath.Join(home, ".clofix", "relay_host_ed25519")
	}
	return "/etc/clofix/relay_host_ed25519"
}

// LoadOrCreateHostKey loads an OpenSSH Ed25519 private key, or generates one.
func LoadOrCreateHostKey(path string) (ssh.Signer, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		path = DefaultHostKeyPath()
	}
	if b, err := os.ReadFile(path); err == nil {
		signer, err := ssh.ParsePrivateKey(b)
		if err != nil {
			return nil, fmt.Errorf("parse host key %s: %w", path, err)
		}
		return signer, nil
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	raw := pem.EncodeToMemory(block)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return nil, err
	}
	return ssh.NewSignerFromKey(priv)
}

// PublicKeyAuthorized returns the OpenSSH authorized_keys line for the signer.
func PublicKeyAuthorized(signer ssh.Signer) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
}

// PublicKeyB64 returns base64 of the SSH wire-format public key (for discovery JSON).
func PublicKeyB64(signer ssh.Signer) string {
	return base64.StdEncoding.EncodeToString(signer.PublicKey().Marshal())
}

// ParseHostKeyB64 parses a discovery host_key (wire base64 or authorized_keys line).
func ParseHostKeyB64(s string) (ssh.PublicKey, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty host key")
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

// FingerprintSHA256 returns SHA256 fingerprint string like OpenSSH.
func FingerprintSHA256(pk ssh.PublicKey) string {
	return ssh.FingerprintSHA256(pk)
}

// ModernServerConfig builds an SSH server config with modern algorithms only.
func ModernServerConfig(hostKey ssh.Signer, passwordCB func(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error)) *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{
		PasswordCallback: passwordCB,
		ServerVersion:    "SSH-2.0-CloFixConnectX",
		Config:           modernAlgoConfig(),
	}
	cfg.AddHostKey(hostKey)
	return cfg
}

// ModernClientConfig builds an SSH client config that pins an expected host key.
func ModernClientConfig(user, password string, expectedHostKey ssh.PublicKey) *ssh.ClientConfig {
	want := expectedHostKey.Marshal()
	return &ssh.ClientConfig{
		User: user,
		Auth: []ssh.AuthMethod{ssh.Password(password)},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			got := key.Marshal()
			if subtle.ConstantTimeCompare(got, want) != 1 {
				return fmt.Errorf("connectx host key mismatch (got %s)", ssh.FingerprintSHA256(key))
			}
			return nil
		},
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
		Timeout:           20 * time.Second,
		Config:            modernAlgoConfig(),
	}
}

func modernAlgoConfig() ssh.Config {
	return ssh.Config{
		KeyExchanges: []string{
			"curve25519-sha256",
			"curve25519-sha256@libssh.org",
			"ecdh-sha2-nistp256",
		},
		Ciphers: []string{
			"chacha20-poly1305@openssh.com",
			"aes256-gcm@openssh.com",
			"aes128-gcm@openssh.com",
		},
		MACs: []string{
			"hmac-sha2-256-etm@openssh.com",
			"hmac-sha2-512-etm@openssh.com",
			"hmac-sha2-256",
		},
	}
}

// DialSession opens an SSH session channel to the relay data plane.
func DialSession(addr, user, password, hostKeyB64 string) (*ssh.Client, *ssh.Session, io.ReadWriteCloser, error) {
	pk, err := ParseHostKeyB64(hostKeyB64)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("host key: %w", err)
	}
	cfg := ModernClientConfig(user, password, pk)
	client, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		return nil, nil, nil, err
	}
	sess, err := client.NewSession()
	if err != nil {
		_ = client.Close()
		return nil, nil, nil, err
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, nil, nil, err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, nil, nil, err
	}
	if err := sess.Shell(); err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, nil, nil, err
	}
	return client, sess, &rwc{r: stdout, w: stdin, c: sess}, nil
}

type rwc struct {
	r io.Reader
	w io.WriteCloser
	c io.Closer
}

func (p *rwc) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *rwc) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *rwc) Close() error {
	_ = p.w.Close()
	return p.c.Close()
}

// ChannelConn adapts an ssh.Channel to net.Conn for the relay hub.
type ChannelConn struct {
	ssh.Channel
}

func (c ChannelConn) LocalAddr() net.Addr                { return addr("ssh-local") }
func (c ChannelConn) RemoteAddr() net.Addr               { return addr("ssh-remote") }
func (c ChannelConn) SetDeadline(t time.Time) error      { return nil }
func (c ChannelConn) SetReadDeadline(t time.Time) error  { return nil }
func (c ChannelConn) SetWriteDeadline(t time.Time) error { return nil }

type addr string

func (a addr) Network() string { return "ssh" }
func (a addr) String() string  { return string(a) }

// HostPortFromURL extracts host:port from http(s):// or ssh:// or bare host:port.
func HostPortFromURL(u, defaultPort string) string {
	u = strings.TrimSpace(u)
	u = strings.TrimPrefix(u, "http://")
	u = strings.TrimPrefix(u, "https://")
	u = strings.TrimPrefix(u, "ssh://")
	u = strings.TrimRight(u, "/")
	if u == "" {
		return ""
	}
	if !strings.Contains(u, ":") {
		if defaultPort == "" {
			defaultPort = "8091"
		}
		return net.JoinHostPort(u, defaultPort)
	}
	// already host:port (or IPv6 in brackets)
	if _, _, err := net.SplitHostPort(u); err == nil {
		return u
	}
	return u
}
