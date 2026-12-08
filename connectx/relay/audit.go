package relay

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"
)

// CommandAuditEvent is posted to Admin when command_audit is enabled.
type CommandAuditEvent struct {
	InstanceID     string    `json:"instance_id"`
	SessionID      string    `json:"session_id"`
	RelaySessionID string    `json:"relay_session_id"`
	Command        string    `json:"command"`
	Denied         bool      `json:"denied"`
	At             time.Time `json:"at"`
}

type auditSink struct {
	url      string
	token    string
	instID   string
	sessID   string
	relayID  string
	client   *http.Client
	mu       sync.Mutex
	lastPost time.Time
}

func newAuditSink(url, token, instID, sessID, relayID string) *auditSink {
	url = strings.TrimSpace(url)
	if url == "" {
		return nil
	}
	return &auditSink{
		url: url, token: strings.TrimSpace(token),
		instID: instID, sessID: sessID, relayID: relayID,
		client: &http.Client{Timeout: 3 * time.Second},
	}
}

func sanitizeCommand(cmd string) string {
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return ""
	}
	lower := strings.ToLower(cmd)
	for _, needle := range []string{"password", "passwd ", "secret", "token=", "api_key", "apikey"} {
		if strings.Contains(lower, needle) {
			return "[redacted command]"
		}
	}
	runes := []rune(cmd)
	if len(runes) > 240 {
		return string(runes[:240]) + "…"
	}
	return cmd
}

func (a *auditSink) post(cmd string, denied bool) {
	if a == nil {
		return
	}
	cmd = sanitizeCommand(cmd)
	if cmd == "" {
		return
	}
	// Soft rate limit: avoid flooding Admin on paste storms.
	a.mu.Lock()
	if time.Since(a.lastPost) < 50*time.Millisecond {
		a.mu.Unlock()
		return
	}
	a.lastPost = time.Now()
	a.mu.Unlock()

	body, _ := json.Marshal(CommandAuditEvent{
		InstanceID: a.instID, SessionID: a.sessID, RelaySessionID: a.relayID,
		Command: cmd, Denied: denied, At: time.Now().UTC(),
	})
	req, err := http.NewRequest(http.MethodPost, a.url, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if a.token != "" {
		req.Header.Set("X-Clofix-Relay-Token", a.token)
	}
	go func() {
		resp, err := a.client.Do(req)
		if err != nil {
			return
		}
		_ = resp.Body.Close()
	}()
}
