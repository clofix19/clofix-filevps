package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/clofix/connectx/policy"
	"github.com/clofix/filevps/admin/internal/sshsecure"
	"github.com/clofix/filevps/admin/internal/store"
	"github.com/clofix/filevps/worker/pkg/proto"
)

// connectXJITMinutes is legacy; idle policy uses connectXIdleMinutes (in connectx_zt.go).
func connectXJITMinutes(spec proto.InstanceSpec) int {
	return connectXIdleMinutes(spec)
}

func connectXDenyProfile(spec proto.InstanceSpec) string {
	if spec.ConnectXZT != nil && spec.ConnectXZT.Commands.Profile != "" {
		p := strings.ToLower(strings.TrimSpace(spec.ConnectXZT.Commands.Profile))
		switch p {
		case policy.ProfileOff, policy.ProfileStrict, policy.ProfileCustom:
			return p
		}
	}
	p := strings.ToLower(strings.TrimSpace(spec.ConnectXDenyProfile))
	switch p {
	case policy.ProfileOff, policy.ProfileStrict, policy.ProfileCustom:
		return p
	default:
		if len(spec.ConnectXDenyExtra) > 0 {
			return policy.ProfileCustom
		}
		return policy.ProfileStrict
	}
}

func connectXRootLoginAllowed(spec proto.InstanceSpec) bool {
	return connectXZT(spec).Access.RootLogin
}

func connectXMaxSessions(spec proto.InstanceSpec) int {
	zt := connectXZT(spec)
	max := zt.Session.MaxSessions
	if max <= 0 {
		max = 3
	}
	if lim := zt.Network.ConcurrentLimit; lim > 0 && lim < max {
		max = lim
	}
	return max
}

func connectXBindSourceIP(spec proto.InstanceSpec) bool {
	return connectXZT(spec).Access.BindSourceIP
}

// connectXZeroTrust validates an active ConnectX admin session against the target VPS.
func (s *Server) connectXZeroTrust(sess sshsecure.Session, inst store.Instance) error {
	now := time.Now().UTC()
	if sess.Status != sshsecure.StatusActive {
		return fmt.Errorf("session not active")
	}
	if sess.ExpiresAt.Before(now) || sess.IdleExpiresAt.Before(now) {
		_, _ = s.sshSecure().RevokeSession(sess.ID, "system", "expired")
		return fmt.Errorf("session expired")
	}
	if sess.InstanceID == "" || sess.InstanceID != inst.ID {
		return fmt.Errorf("session not authorized for this VPS")
	}
	if inst.Spec.SSHLoginBlocked != nil && *inst.Spec.SSHLoginBlocked {
		return fmt.Errorf("shell access is blocked for this VPS")
	}
	if !connectXZT(inst.Spec).Commands.ShellAccess {
		return fmt.Errorf("shell access is blocked for this VPS")
	}
	if !connectXScheduleAllowed(inst.Spec, now) {
		return fmt.Errorf("access outside allowed schedule")
	}
	return nil
}

func (s *Server) connectXEnforceSessionCap(inst store.Instance) error {
	max := connectXMaxSessions(inst.Spec)
	active, err := s.sshSecure().Repo.ListSessions(inst.ID, []string{sshsecure.StatusActive}, 50)
	if err != nil {
		return nil
	}
	if len(active) > max {
		return fmt.Errorf("max concurrent ConnectX sessions reached (%d)", max)
	}
	return nil
}

func (s *Server) relayControlHeaders() http.Header {
	h := make(http.Header)
	h.Set("Content-Type", "application/json")
	if tok := strings.TrimSpace(envOr("CLOFIX_RELAY_CONTROL_TOKEN", "")); tok != "" {
		h.Set("X-Clofix-Relay-Token", tok)
	}
	return h
}

func (s *Server) closeRelaySession(relaySID string) {
	relaySID = strings.TrimSpace(relaySID)
	if relaySID == "" {
		return
	}
	base := strings.TrimRight(envOr("CLOFIX_RELAY_URL_INTERNAL", envOr("CLOFIX_RELAY_URL", "http://127.0.0.1:8091")), "/")
	req, err := http.NewRequest(http.MethodPost, base+"/v1/relay/sessions/"+relaySID+"/close", nil)
	if err != nil {
		return
	}
	req.Header = s.relayControlHeaders()
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
}

func (s *Server) bindRelaySession(relaySID, adminSessionID, instanceID string, spec proto.InstanceSpec) error {
	relaySID = strings.TrimSpace(relaySID)
	if relaySID == "" {
		return fmt.Errorf("relay session id required")
	}
	base := strings.TrimRight(envOr("CLOFIX_RELAY_URL_INTERNAL", envOr("CLOFIX_RELAY_URL", "http://127.0.0.1:8091")), "/")
	// Idle-only on the data plane: keystrokes extend the window; pairing expiry does not apply after login.
	zt := connectXZT(spec)
	idleSec := zt.Session.IdleMinutes * 60
	if idleSec <= 0 {
		idleSec = 15 * 60
	}
	denyProfile, denyExtra := effectiveCommandDeny(spec)
	bodyMap := map[string]any{
		"idle_seconds": idleSec,
		"deny_profile": denyProfile,
		"deny_extra":   denyExtra,
	}
	if to := zt.Network.ConnectTimeoutSec; to > 0 {
		bodyMap["connect_timeout_sec"] = to
	}
	if hard := connectXHardExpiryMinutes(spec); hard > 0 {
		bodyMap["expires_at"] = time.Now().UTC().Add(time.Duration(hard) * time.Minute).Format(time.RFC3339)
	}
	if zt.Audit.CommandAudit {
		auditBase := strings.TrimRight(envOr("CLOFIX_ADMIN_URL_INTERNAL", envOr("CLOFIX_ADMIN_URL", "http://127.0.0.1:8080")), "/")
		bodyMap["command_audit"] = true
		bodyMap["audit_url"] = auditBase + "/v1/connectx/command-audit"
		bodyMap["audit_token"] = strings.TrimSpace(envOr("CLOFIX_RELAY_CONTROL_TOKEN", ""))
		bodyMap["instance_id"] = instanceID
		bodyMap["session_id"] = adminSessionID
	}
	body, _ := json.Marshal(bodyMap)
	req, err := http.NewRequest(http.MethodPost, base+"/v1/relay/sessions/"+relaySID+"/bind", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header = s.relayControlHeaders()
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return fmt.Errorf("relay bind failed: %s %s", resp.Status, strings.TrimSpace(string(raw)))
	}
	return nil
}
