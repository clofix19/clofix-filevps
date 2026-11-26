// Package hostapi is the worker-side Host API that guests call for StateGuard
// and other host-enforced security operations (HMAC over the bridge gateway).
package hostapi

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/clofix/filevps/worker/pkg/proto"
)

const (
	ListenAddr = "10.231.0.1:7591"
	DefaultURL = "http://10.231.0.1:7591"
)

// Engine is the subset of lifecycle.Engine used by the Host API.
type Engine interface {
	StateDirPath() string
	StateGuardInit(instanceID string) (proto.StateGuardResult, error)
	StateGuardCapture(instanceID string) (proto.StateGuardResult, error)
	StateGuardVerify(instanceID string) (proto.StateGuardResult, error)
}

// ResultSink reports guest-driven StateGuard work to the controller via heartbeat.
type ResultSink interface {
	ReportStateGuard(res proto.OpResult)
}

// Server authenticates guest calls and dispatches to the lifecycle engine.
type Server struct {
	Engine Engine
	Sink   ResultSink
	mu     sync.Mutex
	tokens map[string]string // instanceID -> shared secret
	nonces map[string]int64
}

func New(eng Engine) *Server {
	return &Server{
		Engine: eng,
		tokens: map[string]string{},
		nonces: map[string]int64{},
	}
}

func (s *Server) SetResultSink(sink ResultSink) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Sink = sink
}

func (s *Server) SetToken(instanceID, token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[instanceID] = token
}

func (s *Server) RemoveToken(instanceID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.tokens, instanceID)
}

// ListenAndServe binds the bridge gateway address so guests can reach the host.
func (s *Server) ListenAndServe() error {
	ln, err := net.Listen("tcp", ListenAddr)
	if err != nil {
		time.Sleep(2 * time.Second)
		ln, err = net.Listen("tcp", ListenAddr)
		if err != nil {
			return err
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/security/", s.handle)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	})
	log.Printf("host API listening on %s (guest StateGuard proxy)", ListenAddr)
	return http.Serve(ln, mux)
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "read", 400)
		return
	}
	var req struct {
		Action    string         `json:"action"`
		TenantID  string         `json:"tenant_id"`
		Nonce     string         `json:"nonce"`
		Timestamp int64          `json:"ts"`
		Payload   map[string]any `json:"payload"`
	}
	if json.Unmarshal(body, &req) != nil || req.TenantID == "" {
		http.Error(w, "json", 400)
		return
	}
	s.mu.Lock()
	tok := s.tokens[req.TenantID]
	s.mu.Unlock()
	if tok == "" {
		http.Error(w, "unauthorized", 401)
		return
	}
	sig := r.Header.Get("X-Clofix-Signature")
	mac := hmac.New(sha256.New, []byte(tok))
	mac.Write(body)
	expect := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(sig), []byte(expect)) {
		http.Error(w, "bad signature", 401)
		return
	}
	now := time.Now().UTC().Unix()
	if abs(now-req.Timestamp) > 60 {
		http.Error(w, "ts skew", 401)
		return
	}
	s.mu.Lock()
	if _, seen := s.nonces[req.Nonce]; seen {
		s.mu.Unlock()
		http.Error(w, "replay", 401)
		return
	}
	s.nonces[req.Nonce] = now
	s.mu.Unlock()

	action := req.Action
	if action == "" {
		action = strings.TrimPrefix(r.URL.Path, "/v1/security/")
	}
	ok, msg, data := s.dispatch(action, req.TenantID, req.Payload)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": ok, "message": msg, "data": data})
}

func (s *Server) dispatch(action, instanceID string, payload map[string]any) (bool, string, map[string]any) {
	if s.Engine == nil {
		return false, "engine unavailable", nil
	}
	switch action {
	case "stateguard-status":
		stateDir := s.Engine.StateDirPath()
		path := filepath.Join(stateDir, "instances", instanceID, "stateguard", "last-capture.json")
		active := filepath.Join(stateDir, "instances", instanceID, "stateguard", "active.json")
		data := map[string]any{
			"instance_id": instanceID,
			"enforced":    true,
			"host":        true,
		}
		if b, err := os.ReadFile(active); err == nil {
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			data["active"] = m
		}
		if b, err := os.ReadFile(path); err == nil {
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			data["last_capture"] = m
		} else {
			data["last_capture"] = nil
			data["message"] = "repo may be uninitialized — run: clofix stateguard init"
		}
		return true, "ok", data
	case "stateguard-init":
		out, err := s.Engine.StateGuardInit(instanceID)
		s.report(out, err)
		return resultFrom(out, err)
	case "stateguard-diff", "stateguard-capture":
		out, err := s.Engine.StateGuardCapture(instanceID)
		s.report(out, err)
		return resultFrom(out, err)
	case "stateguard-verify":
		out, err := s.Engine.StateGuardVerify(instanceID)
		s.report(out, err)
		return resultFrom(out, err)
	case "stateguard-request-commit":
		out, err := s.Engine.StateGuardCapture(instanceID)
		out.Action = proto.ActionStateGuardRequestCommit
		if payload != nil {
			if m, _ := payload["message"].(string); m != "" {
				out.Message = strings.TrimSpace(m)
			}
		}
		s.report(out, err)
		ok, msg, data := resultFrom(out, err)
		if data == nil {
			data = map[string]any{}
		}
		data["note"] = "capture refreshed; create signed commit from Dashboard → StateGuard (Secure SSH required)"
		if out.Message != "" {
			data["requested_message"] = out.Message
		}
		return ok, msg, data
	default:
		return false, "unknown or denied action (host-enforced)", nil
	}
}

func resultFrom(out proto.StateGuardResult, err error) (bool, string, map[string]any) {
	b, _ := json.Marshal(out)
	var data map[string]any
	_ = json.Unmarshal(b, &data)
	if err != nil {
		return false, err.Error(), data
	}
	return true, "ok", data
}

func (s *Server) report(out proto.StateGuardResult, err error) {
	s.mu.Lock()
	sink := s.Sink
	s.mu.Unlock()
	if sink == nil || out.InstanceID == "" || out.Action == "" {
		return
	}
	cp := out
	opID := cp.InstanceID + "/" + cp.Action + "/guest-" + fmtRand()
	res := proto.OpResult{OpID: opID, OK: err == nil, StateGuard: &cp}
	if err != nil {
		res.Error = err.Error()
	}
	sink.ReportStateGuard(res)
}

func fmtRand() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func abs(x int64) int64 {
	if x < 0 {
		return -x
	}
	return x
}

// EnsureInstanceToken creates/persists a per-VPS host API token under the instance dir.
func EnsureInstanceToken(stateDir, instanceID string) (string, error) {
	path := filepath.Join(stateDir, "instances", instanceID, "host-api.token")
	if b, err := os.ReadFile(path); err == nil {
		tok := strings.TrimSpace(string(b))
		if tok != "" {
			return tok, nil
		}
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(raw)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(tok+"\n"), 0o600); err != nil {
		return "", err
	}
	return tok, nil
}
