// clofix-agent runs on the VPS (or local lab): outbound attach to relay → local shell/sshd.
// Pairing tokens are never delivered here — only relay session IDs after Admin OTP.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/clofix/connectx/identity"
	"github.com/clofix/connectx/sshtunnel"
	"github.com/creack/pty"
)

func env(k, d string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return d
}

func main() {
	agent, err := identity.Generate()
	if err != nil {
		log.Fatal(err)
	}
	relayURL := strings.TrimRight(env("CLOFIX_RELAY_URL", "http://127.0.0.1:8091"), "/")
	relaySSH := env("CLOFIX_RELAY_SSH", "127.0.0.1:8091")
	hostKey := env("CLOFIX_RELAY_HOST_KEY_B64", "")
	if hostKey == "" {
		hostKey = fetchHostKey(relayURL)
	}
	mode := strings.ToLower(env("CLOFIX_AGENT_MODE", "shell")) // shell | tcp
	sshd := env("CLOFIX_LOCAL_SSHD", "127.0.0.1:22")
	listen := env("CLOFIX_AGENT_LISTEN", "127.0.0.1:8094")
	shell := env("CLOFIX_AGENT_SHELL", "")
	if shell == "" {
		shell = env("SHELL", "/bin/zsh")
	}

	log.Printf("clofix-agent id=%s relay=%s ssh=%s mode=%s listen=%s", agent.ID, relayURL, relaySSH, mode, listen)

	var mu sync.Mutex
	seen := map[string]bool{}

	attach := func(sessionID string) {
		mu.Lock()
		if seen[sessionID] {
			mu.Unlock()
			return
		}
		seen[sessionID] = true
		mu.Unlock()
		go func() {
			var err error
			if mode == "tcp" {
				err = attachTCP(relaySSH, hostKey, sessionID, sshd)
			} else {
				err = attachShell(relaySSH, hostKey, sessionID, shell)
			}
			if err != nil {
				log.Printf("attach %s: %v", sessionID, err)
				mu.Lock()
				delete(seen, sessionID)
				mu.Unlock()
			}
		}()
	}

	if sid := env("CLOFIX_RELAY_SESSION_ID", ""); sid != "" {
		attach(sid)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/attach", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			SessionID string `json:"session_id"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil || body.SessionID == "" {
			http.Error(w, `{"error":"session_id required"}`, 400)
			return
		}
		attach(body.SessionID)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"attaching"}`))
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(200)
		_, _ = fmt.Fprintf(w, "ok %s mode=%s", agent.ID, mode)
	})
	log.Fatal(http.ListenAndServe(listen, mux))
}

func fetchHostKey(relayURL string) string {
	resp, err := http.Get(strings.TrimRight(relayURL, "/") + "/v1/relay/host-key")
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	var out struct {
		HostKey string `json:"host_key"`
	}
	if json.NewDecoder(resp.Body).Decode(&out) != nil {
		return ""
	}
	return strings.TrimSpace(out.HostKey)
}

func dialAgent(relaySSH, hostKey, sessionID string) (io.ReadWriteCloser, func(), error) {
	if hostKey == "" {
		return nil, nil, fmt.Errorf("missing relay host key")
	}
	addr := sshtunnel.HostPortFromURL(relaySSH, "8091")
	client, sess, stream, err := sshtunnel.DialSession(addr, sshtunnel.UserAgent, sessionID, hostKey)
	if err != nil {
		return nil, nil, err
	}
	closer := func() {
		_ = stream.Close()
		_ = sess.Close()
		_ = client.Close()
	}
	return stream, closer, nil
}

func attachTCP(relaySSH, hostKey, sessionID, sshd string) error {
	stream, closer, err := dialAgent(relaySSH, hostKey, sessionID)
	if err != nil {
		return err
	}
	defer closer()
	local, err := net.DialTimeout("tcp", sshd, 5*time.Second)
	if err != nil {
		return err
	}
	defer local.Close()
	log.Printf("bridged relay session %s ↔ tcp %s", sessionID, sshd)
	errCh := make(chan error, 2)
	go func() { _, e := io.Copy(local, stream); errCh <- e }()
	go func() { _, e := io.Copy(stream, local); errCh <- e }()
	<-errCh
	return nil
}

func attachShell(relaySSH, hostKey, sessionID, shell string) error {
	stream, closer, err := dialAgent(relaySSH, hostKey, sessionID)
	if err != nil {
		return err
	}
	defer closer()
	cmd := exec.Command(shell, "-il")
	cmd.Env = append(os.Environ(), "TERM=xterm-256color")
	ptmx, err := pty.Start(cmd)
	if err != nil {
		return err
	}
	defer ptmx.Close()
	_ = pty.Setsize(ptmx, &pty.Winsize{Rows: 40, Cols: 120})
	log.Printf("bridged relay session %s ↔ shell %s", sessionID, shell)
	errCh := make(chan error, 2)
	go func() {
		_, e := io.Copy(ptmx, stream)
		_ = ptmx.Close()
		_ = stream.Close()
		errCh <- e
	}()
	go func() {
		_, e := io.Copy(stream, ptmx)
		_ = ptmx.Close()
		_ = stream.Close()
		errCh <- e
	}()
	<-errCh
	_ = cmd.Wait()
	return nil
}
