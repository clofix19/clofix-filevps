// clofix-relay: HTTP session create + SSH data plane on ONE listen port (mux).
// SSH is the crypto wrapper — no separate public SSH port.
package main

import (
	"bufio"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/clofix/connectx/relay"
	"github.com/clofix/connectx/sshtunnel"
	"golang.org/x/crypto/ssh"
)

func env(k, d string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return d
}

func main() {
	hub := relay.NewHub()
	signer, err := sshtunnel.LoadOrCreateHostKey(sshtunnel.DefaultHostKeyPath())
	if err != nil {
		log.Fatal("host key: ", err)
	}
	hostKeyB64 := sshtunnel.PublicKeyB64(signer)
	log.Printf("relay host key fingerprint %s", sshtunnel.FingerprintSHA256(signer.PublicKey()))

	listenAddr := env("CLOFIX_RELAY_LISTEN", ":8091")
	advertise := env("CLOFIX_RELAY_SSH_ADVERTISE", "")
	if advertise == "" {
		advertise = hostPortFromListen(listenAddr, "127.0.0.1:8091")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/relay/sessions", func(w http.ResponseWriter, r *http.Request) {
		s := hub.Open()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"session_id": s.ID, "created_at": s.CreatedAt})
	})
	mux.HandleFunc("GET /v1/relay/host-key", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"host_key":    hostKeyB64,
			"fingerprint": sshtunnel.FingerprintSHA256(signer.PublicKey()),
			"algorithm":   signer.PublicKey().Type(),
			"relay_ssh":   advertise,
		})
	})
	// Legacy HTTP upgrade kept for health diagnostics only — prefer SSH data plane.
	mux.HandleFunc("POST /v1/relay/sessions/{id}/client", func(w http.ResponseWriter, r *http.Request) {
		hijackAttach(hub, w, r, true)
	})
	mux.HandleFunc("POST /v1/relay/sessions/{id}/agent", func(w http.ResponseWriter, r *http.Request) {
		hijackAttach(hub, w, r, false)
	})
	mux.HandleFunc("POST /v1/relay/sessions/{id}/bind", func(w http.ResponseWriter, r *http.Request) {
		if !relayControlOK(r) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		var in struct {
			ExpiresAt         string   `json:"expires_at"`
			IdleSeconds       int      `json:"idle_seconds"`
			ConnectTimeoutSec int      `json:"connect_timeout_sec"`
			DenyProfile       string   `json:"deny_profile"`
			DenyExtra         []string `json:"deny_extra"`
			CommandAudit      bool     `json:"command_audit"`
			AuditURL          string   `json:"audit_url"`
			AuditToken        string   `json:"audit_token"`
			InstanceID        string   `json:"instance_id"`
			SessionID         string   `json:"session_id"`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&in)
		var exp time.Time
		if strings.TrimSpace(in.ExpiresAt) != "" {
			exp, _ = time.Parse(time.RFC3339, strings.TrimSpace(in.ExpiresAt))
		}
		idle := time.Duration(0)
		if in.IdleSeconds > 0 {
			idle = time.Duration(in.IdleSeconds) * time.Second
		} else if exp.IsZero() {
			idle = 15 * time.Minute // default ConnectX idle logout
		}
		connTO := time.Duration(0)
		if in.ConnectTimeoutSec > 0 {
			connTO = time.Duration(in.ConnectTimeoutSec) * time.Second
		}
		cfg := relay.BindConfig{
			HardExpires: exp.UTC(), IdleTTL: idle, ConnectTimeout: connTO,
			Profile: in.DenyProfile, Extra: in.DenyExtra,
			CommandAudit: in.CommandAudit, AuditURL: in.AuditURL, AuditToken: in.AuditToken,
			InstanceID: in.InstanceID, SessionID: in.SessionID,
		}
		if err := hub.BindPolicy(r.PathValue("id"), cfg); err != nil {
			http.Error(w, `{"error":"session not found"}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("POST /v1/relay/sessions/{id}/close", func(w http.ResponseWriter, r *http.Request) {
		if !relayControlOK(r) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		hub.Close(r.PathValue("id"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	})

	sshCfg := sshtunnel.ModernServerConfig(signer, func(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		user := conn.User()
		sid := strings.TrimSpace(string(password))
		if sid == "" {
			return nil, ssh.ErrNoAuth
		}
		if _, err := hub.Get(sid); err != nil {
			return nil, ssh.ErrNoAuth
		}
		if user != sshtunnel.UserClient && user != sshtunnel.UserAgent {
			return nil, ssh.ErrNoAuth
		}
		return &ssh.Permissions{Extensions: map[string]string{
			"session_id": sid,
			"role":       user,
		}}, nil
	})

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		log.Fatal(err)
	}
	httpLn := newChanListener(ln.Addr())
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 15 * time.Second}
	go func() {
		log.Fatal(srv.Serve(httpLn))
	}()

	log.Printf("clofix-relay muxed HTTP+SSH on %s (advertise ssh=%s)", listenAddr, advertise)
	for {
		tcp, err := ln.Accept()
		if err != nil {
			log.Fatal("accept: ", err)
		}
		go routeConn(hub, sshCfg, httpLn, tcp)
	}
}

func relayControlOK(r *http.Request) bool {
	token := strings.TrimSpace(os.Getenv("CLOFIX_RELAY_CONTROL_TOKEN"))
	if token == "" {
		return true // lab default
	}
	got := strings.TrimSpace(r.Header.Get("X-Clofix-Relay-Token"))
	return got != "" && subtleConstantTimeEq(got, token)
}

func subtleConstantTimeEq(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := 0; i < len(a); i++ {
		v |= a[i] ^ b[i]
	}
	return v == 0
}

func hostPortFromListen(listen, fallback string) string {
	listen = strings.TrimSpace(listen)
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return fallback
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

func routeConn(hub *relay.Hub, sshCfg *ssh.ServerConfig, httpLn *chanListener, tcp net.Conn) {
	_ = tcp.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(tcp)
	prefix, err := br.Peek(4)
	_ = tcp.SetDeadline(time.Time{})
	if err != nil {
		_ = tcp.Close()
		return
	}
	pc := &peekedConn{Conn: tcp, r: br}
	if string(prefix) == "SSH-" {
		handleSSHConn(hub, sshCfg, pc)
		return
	}
	httpLn.Enqueue(pc)
}

func handleSSHConn(hub *relay.Hub, cfg *ssh.ServerConfig, tcp net.Conn) {
	_ = tcp.SetDeadline(time.Now().Add(8 * time.Hour))
	sconn, chans, reqs, err := ssh.NewServerConn(tcp, cfg)
	if err != nil {
		_ = tcp.Close()
		return
	}
	go ssh.DiscardRequests(reqs)

	sid := ""
	role := ""
	if sconn.Permissions != nil {
		sid = sconn.Permissions.Extensions["session_id"]
		role = sconn.Permissions.Extensions["role"]
	}
	sess, err := hub.Get(sid)
	if err != nil {
		_ = sconn.Close()
		return
	}

	for newCh := range chans {
		if newCh.ChannelType() != "session" {
			_ = newCh.Reject(ssh.UnknownChannelType, "only session")
			continue
		}
		ch, requests, err := newCh.Accept()
		if err != nil {
			continue
		}
		go func(reqs <-chan *ssh.Request) {
			for req := range reqs {
				ok := req.Type == "shell" || req.Type == "pty-req" || req.Type == "env"
				if req.WantReply {
					_ = req.Reply(ok, nil)
				}
			}
		}(requests)

		wrapped := sshtunnel.ChannelConn{Channel: ch}
		var attachErr error
		if role == sshtunnel.UserClient {
			attachErr = hub.AttachClient(sid, wrapped)
		} else {
			attachErr = hub.AttachAgent(sid, wrapped)
		}
		if attachErr != nil {
			_ = ch.Close()
			_ = sconn.Close()
			return
		}
		<-sess.Done
		_ = ch.Close()
		_ = sconn.Close()
		return
	}
}

func hijackAttach(hub *relay.Hub, w http.ResponseWriter, r *http.Request, clientSide bool) {
	id := r.PathValue("id")
	sess, err := hub.Get(id)
	if err != nil {
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	conn, bufrw, err := hj.Hijack()
	if err != nil {
		return
	}
	_, _ = io.WriteString(bufrw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: clofix-relay\r\nConnection: Upgrade\r\n\r\n")
	_ = bufrw.Flush()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Hour))
	var attachErr error
	if clientSide {
		attachErr = hub.AttachClient(id, conn)
	} else {
		attachErr = hub.AttachAgent(id, conn)
	}
	if attachErr != nil {
		_ = conn.Close()
		return
	}
	<-sess.Done
}

type peekedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *peekedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

type chanListener struct {
	addr   net.Addr
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{addr: addr, ch: make(chan net.Conn, 32), closed: make(chan struct{})}
}

func (l *chanListener) Enqueue(c net.Conn) {
	select {
	case <-l.closed:
		_ = c.Close()
	case l.ch <- c:
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	case c := <-l.ch:
		return c, nil
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return l.addr }
