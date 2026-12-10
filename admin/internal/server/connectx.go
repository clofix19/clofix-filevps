package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/clofix/connectx/pairing"
	"github.com/clofix/connectx/policy"
	cxadmin "github.com/clofix/filevps/admin/internal/connectx"
	"github.com/clofix/filevps/admin/internal/sshsecure"
	"github.com/clofix/filevps/worker/pkg/proto"
)

func (s *Server) ConfigureConnectX(repo cxadmin.Repository) {
	if repo == nil {
		repo = cxadmin.NewMemory()
	}
	s.ConnectX = cxadmin.NewService(repo, s.sshSecure())
	s.wireConnectXPolicy()
}

func (s *Server) connectX() *cxadmin.Service {
	if s.ConnectX == nil {
		s.ConnectX = cxadmin.NewService(cxadmin.NewMemory(), s.sshSecure())
	}
	s.wireConnectXPolicy()
	return s.ConnectX
}

func (s *Server) wireConnectXPolicy() {
	if s.ConnectX == nil || s.ConnectX.ResolvePolicy != nil {
		return
	}
	s.ConnectX.ResolvePolicy = func(instanceID string) cxadmin.PairPolicy {
		inst, err := s.Store.GetInstance(instanceID)
		if err != nil {
			return cxadmin.DefaultPairPolicy()
		}
		return pairPolicyFromZT(connectXZT(inst.Spec))
	}
}

func (s *Server) connectXRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/instances/{id}/ssh-secure/pairing", s.auth(s.issueConnectXPairing))
	mux.HandleFunc("GET /api/instances/{id}/ssh-secure/pairing", s.auth(s.listConnectXPairing))
	mux.HandleFunc("GET /api/instances/{id}/ssh-secure/pairing/{pid}", s.auth(s.revealConnectXPairing))
	mux.HandleFunc("DELETE /api/instances/{id}/ssh-secure/pairing/{pid}", s.auth(s.deleteConnectXPairing))
	mux.HandleFunc("GET /api/instances/{id}/ssh-secure/ip-blocks", s.auth(s.listConnectXIPBlocks))
	mux.HandleFunc("POST /api/instances/{id}/ssh-secure/ip-blocks/allow", s.auth(s.allowConnectXIP))
	mux.HandleFunc("GET /api/connectx/client-config", s.auth(s.getConnectXClientConfig))
	mux.HandleFunc("GET /api/instances/{id}/connectx/policy", s.auth(s.getConnectXPolicy))
	mux.HandleFunc("PUT /api/instances/{id}/connectx/policy", s.auth(s.putConnectXPolicy))
	// Public client API (no Admin URL in binary — discovery points here)
	mux.HandleFunc("POST /v1/connectx/pair", s.connectXSubmitPair)
	mux.HandleFunc("POST /v1/connectx/otp", s.connectXVerifyOTP)
	mux.HandleFunc("POST /v1/connectx/connect", s.connectXAuthorizeConnect)
	mux.HandleFunc("POST /v1/connectx/command-audit", s.connectXCommandAudit)
}

// connectXPublicClientConfig is safe for UI / operator handoff (no pepper / private keys).
// Client UX is just: clofix <CF-key> — no config.cf required.
func connectXPublicClientConfig() map[string]any {
	route := cxadmin.AdminRoute()
	disc := envOr("CLOFIX_DISCOVERY_PUBLIC_URL", envOr("CLOFIX_DISCOVERY_URL", "http://127.0.0.1:8092"))
	relay := envOr("CLOFIX_RELAY_PUBLIC_URL", envOr("CLOFIX_RELAY_URL", "http://127.0.0.1:8091"))
	relaySSH := connectXRelaySSHAdvertise()
	hostKey := connectXHostKey()
	disc = strings.TrimRight(disc, "/")
	relay = strings.TrimRight(relay, "/")
	return map[string]any{
		"product":        "CloFix ConnectX",
		"route":          route,
		"discovery_url":  disc,
		"relay_url":      relay,
		"relay_ssh":      relaySSH,
		"host_key":       hostKey,
		"client_command": "clofix <key>",
		"key_format":     "CF-<TOKEN>" + route,
		"pairing_ttl":    "1h",
		"otp":            "8 digits · 5 minutes · 5 attempts",
		"access_model":   "no public SSH — paste CF key into clofix, then dashboard OTP",
		"transport":      "SSH relay",
		"idle_minutes":   []int{5, 15, 30, 60},
		"jit_minutes":    []int{5, 15, 30, 60},
		"usage":          "clofix CF-…" + route,
	}
}

func (s *Server) getConnectXPolicy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	zt := connectXZT(inst.Spec)
	writeJSON(w, 200, map[string]any{
		"zt":             zt,
		"deny_defaults":  policy.DefaultRules(),
		"idle_minutes":   zt.Session.IdleMinutes,
		"max_sessions":   zt.Session.MaxSessions,
		"bind_source_ip": zt.Access.BindSourceIP,
		"root_login":     zt.Access.RootLogin,
		"deny_profile":   zt.Commands.Profile,
		"deny_extra":     zt.Commands.DenyExtra,
		"shell_blocked":  inst.Spec.SSHLoginBlocked != nil && *inst.Spec.SSHLoginBlocked,
		"status": map[string]string{
			"session": "live", "access": "mixed", "commands": "best-effort",
			"network": "mixed", "auth": "mixed", "files": "planned", "audit": "live",
		},
	})
}

func (s *Server) putConnectXPolicy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	p := principalFrom(r)
	if p.Role == "Read Only" || (!hasIAMPermission(p, "security:manage") && !hasIAMPermission(p, "instances:manage")) {
		fail(w, http.StatusForbidden, "permission denied")
		return
	}
	var in struct {
		ZT           *proto.ConnectXZeroTrust `json:"zt"`
		IdleMinutes  *int                     `json:"idle_minutes"`
		JITMinutes   *int                     `json:"jit_minutes"`
		MaxSessions  *int                     `json:"max_sessions"`
		BindSourceIP *bool                    `json:"bind_source_ip"`
		DenyProfile  string                   `json:"deny_profile"`
		DenyExtra    []string                 `json:"deny_extra"`
		RootLogin    *bool                    `json:"root_login"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10)).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "invalid body")
		return
	}
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	zt := connectXZT(inst.Spec)
	if in.ZT != nil {
		zt = normalizeConnectXZT(*in.ZT)
	}
	// Flat field overlays (older UI / partial saves).
	if in.IdleMinutes != nil {
		zt.Session.IdleMinutes = policy.NormalizeIdleMinutes(*in.IdleMinutes)
	} else if in.JITMinutes != nil {
		zt.Session.IdleMinutes = policy.NormalizeIdleMinutes(*in.JITMinutes)
	}
	if in.MaxSessions != nil {
		zt.Session.MaxSessions = *in.MaxSessions
	}
	if in.BindSourceIP != nil {
		zt.Access.BindSourceIP = *in.BindSourceIP
	}
	if in.RootLogin != nil {
		zt.Access.RootLogin = *in.RootLogin
	}
	if in.DenyProfile != "" {
		zt.Commands.Profile = in.DenyProfile
	}
	if in.DenyExtra != nil {
		zt.Commands.DenyExtra = in.DenyExtra
	}
	zt = normalizeConnectXZT(zt)
	syncLegacyFromZT(&inst.Spec, zt)
	if err := s.Store.SaveInstance(inst); err != nil {
		fail(w, http.StatusInternalServerError, "could not save policy")
		return
	}
	s.audit(r, "connectx.policy.update", id, "ok", map[string]any{
		"idle_minutes": zt.Session.IdleMinutes, "max_sessions": zt.Session.MaxSessions,
		"root_login": zt.Access.RootLogin, "deny_profile": zt.Commands.Profile,
	})
	writeJSON(w, 200, map[string]any{
		"zt": zt, "deny_defaults": policy.DefaultRules(),
		"idle_minutes": zt.Session.IdleMinutes, "max_sessions": zt.Session.MaxSessions,
		"bind_source_ip": zt.Access.BindSourceIP, "root_login": zt.Access.RootLogin,
		"deny_profile": zt.Commands.Profile, "deny_extra": zt.Commands.DenyExtra,
	})
}

// connectXRelaySSHAdvertise is the client-facing SSH data-plane address (host:port).
func connectXRelaySSHAdvertise() string {
	if v := strings.TrimSpace(envOr("CLOFIX_RELAY_SSH", "")); v != "" {
		return v
	}
	return "127.0.0.1:8091"
}

// connectXRelaySSHInternal is what Docker workers use to reach the host muxed relay.
func connectXRelaySSHInternal() string {
	if v := strings.TrimSpace(envOr("CLOFIX_RELAY_SSH_INTERNAL", "")); v != "" {
		return v
	}
	return "host.docker.internal:8091"
}

// connectXHostKey returns the relay Ed25519 host public key (wire base64).
// Prefer CLOFIX_RELAY_HOST_KEY_PUB / _B64 — CLOFIX_RELAY_HOST_KEY is the relay private-key path.
func connectXHostKey() string {
	if v := strings.TrimSpace(envOr("CLOFIX_RELAY_HOST_KEY_PUB", envOr("CLOFIX_RELAY_HOST_KEY_B64", ""))); v != "" {
		return v
	}
	relay := strings.TrimRight(envOr("CLOFIX_RELAY_URL_INTERNAL", envOr("CLOFIX_RELAY_URL", "http://127.0.0.1:8091")), "/")
	resp, err := http.Get(relay + "/v1/relay/host-key")
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return ""
	}
	var out struct {
		HostKey string `json:"host_key"`
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if json.Unmarshal(raw, &out) != nil {
		return ""
	}
	return strings.TrimSpace(out.HostKey)
}

func (s *Server) connectXTargetMeta(instanceID string) (name, org, accountID string) {
	name, org, accountID = instanceID, "—", ""
	inst, err := s.Store.GetInstance(instanceID)
	if err != nil {
		return
	}
	accountID = inst.AccountID
	if h := strings.TrimSpace(inst.Spec.Hostname); h != "" {
		name = h
	} else {
		name = inst.ID
	}
	org = accountID
	if accountID != "" {
		if acc, err := s.Store.GetAccount(accountID); err == nil && strings.TrimSpace(acc.Name) != "" {
			org = acc.Name
		}
	}
	if org == "" {
		org = "—"
	}
	return
}

func (s *Server) getConnectXClientConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"connectx": connectXPublicClientConfig()})
}

func (s *Server) issueConnectXPairing(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	p := principalFrom(r)
	if p.Role == "Read Only" || (!hasIAMPermission(p, "security:manage") && !hasIAMPermission(p, "instances:manage")) {
		fail(w, http.StatusForbidden, "permission denied")
		return
	}
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	zt := connectXZT(inst.Spec)
	ttl := time.Duration(zt.Auth.PairingExpiryMinutes) * time.Minute
	if ttl <= 0 {
		ttl = pairing.PairTTL
	}
	rec, err := s.connectX().IssuePairingTTL(inst.AccountID, id, ttl)
	if err != nil {
		fail(w, sshsecure.HTTPStatus(err), sshsecure.FormatError(err))
		return
	}
	s.audit(r, "connectx.pairing.issue", id, "ok", map[string]any{
		"pairing_id": rec.ID, "expires_at": rec.ExpiresAt, // never log token
	})
	mins := zt.Auth.PairingExpiryMinutes
	if mins <= 0 {
		mins = 5
	}
	writeJSON(w, 201, map[string]any{
		"pairing": map[string]any{
			"id": rec.ID, "key": rec.KeyDisplay, "status": rec.Status,
			"admin_route": rec.AdminRoute, "created_at": rec.CreatedAt, "expires_at": rec.ExpiresAt,
			"masked": pairing.MaskDisplay(rec.AdminRoute),
		},
		"message": "One-time key valid for " + strconv.Itoa(mins) + "m unused. Show/Copy while valid. Expired keys auto-delete. Client: clofix <key>",
	})
}

func (s *Server) listConnectXPairing(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	if _, err := s.Store.GetInstance(id); err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	list, err := s.connectX().ListPairing(id)
	if err != nil {
		fail(w, http.StatusInternalServerError, "pairing list unavailable")
		return
	}
	writeJSON(w, 200, map[string]any{"pairing_keys": publicPairingList(list)})
}

func publicPairingList(list []pairing.Record) []map[string]any {
	out := make([]map[string]any, 0, len(list))
	for _, r := range list {
		out = append(out, map[string]any{
			"id": r.ID, "key": pairing.MaskDisplay(r.AdminRoute), "status": r.Status,
			"admin_route": r.AdminRoute, "challenge_id": r.ChallengeID,
			"created_at": r.CreatedAt, "expires_at": r.ExpiresAt, "used_at": r.UsedAt,
			"can_show": r.KeyDisplay != "" && r.Status != "expired",
		})
	}
	return out
}

func (s *Server) revealConnectXPairing(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	pid := r.PathValue("pid")
	if !apiInstanceID.MatchString(id) || pid == "" {
		fail(w, http.StatusBadRequest, "invalid id")
		return
	}
	p := principalFrom(r)
	if p.Role == "Read Only" || (!hasIAMPermission(p, "security:manage") && !hasIAMPermission(p, "instances:manage")) {
		fail(w, http.StatusForbidden, "permission denied")
		return
	}
	if _, err := s.Store.GetInstance(id); err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	rec, err := s.connectX().RevealPairing(id, pid)
	if err != nil {
		fail(w, http.StatusNotFound, "pairing key not available")
		return
	}
	s.audit(r, "connectx.pairing.reveal", id, "ok", map[string]any{"pairing_id": rec.ID})
	writeJSON(w, 200, map[string]any{
		"pairing": map[string]any{
			"id": rec.ID, "key": rec.KeyDisplay, "status": rec.Status,
			"admin_route": rec.AdminRoute, "expires_at": rec.ExpiresAt,
		},
	})
}

func (s *Server) deleteConnectXPairing(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	pid := r.PathValue("pid")
	if !apiInstanceID.MatchString(id) || pid == "" {
		fail(w, http.StatusBadRequest, "invalid id")
		return
	}
	p := principalFrom(r)
	if p.Role == "Read Only" || (!hasIAMPermission(p, "security:manage") && !hasIAMPermission(p, "instances:manage")) {
		fail(w, http.StatusForbidden, "permission denied")
		return
	}
	if _, err := s.Store.GetInstance(id); err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	if err := s.connectX().DeletePairing(id, pid); err != nil {
		fail(w, http.StatusNotFound, "pairing key not found")
		return
	}
	s.audit(r, "connectx.pairing.delete", id, "ok", map[string]any{"pairing_id": pid})
	writeJSON(w, 200, map[string]any{"deleted": pid})
}

// pairingUsedMessage explains a one-time key that was already consumed. A key
// becomes "pending" on first submit, so an attempt abandoned before OTP also burns it.
func pairingUsedMessage(rec pairing.Record) string {
	const next = " — each key works once; generate a new pairing key in FileVPS → ConnectX"
	at := ""
	if rec.UsedAt != nil {
		at = " at " + rec.UsedAt.UTC().Format("2006-01-02 15:04 UTC")
	}
	if rec.Status == "pending" {
		return "pairing key already submitted" + at + " (waiting for OTP or abandoned before OTP)" + next
	}
	return "pairing key already used" + at + next
}

func (s *Server) connectXSubmitPair(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Key      string `json:"key"`
		ClientID string `json:"client_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&in); err != nil || strings.TrimSpace(in.Key) == "" {
		fail(w, http.StatusBadRequest, "key required")
		return
	}
	ip := clientIP(r)
	clientID := strings.TrimSpace(in.ClientID)
	if blk, err := s.connectX().CheckIPBlocked(ip); err != nil {
		mins := int(cxadmin.RemainingBlock(blk).Minutes() + 0.5)
		if mins < 1 {
			mins = 1
		}
		fail(w, http.StatusTooManyRequests, "too many failed attempts — try again in "+strconv.Itoa(mins)+" minutes (or ask admin to allow your IP)")
		return
	}
	rec, chal, err := s.connectX().SubmitPairing(strings.TrimSpace(in.Key), ip, clientID)
	if err != nil {
		if err == cxadmin.ErrIPBlocked {
			blk, _ := s.connectX().CheckIPBlocked(ip)
			mins := int(cxadmin.RemainingBlock(blk).Minutes() + 0.5)
			if mins < 1 {
				mins = 1
			}
			fail(w, http.StatusTooManyRequests, "too many failed attempts — try again in "+strconv.Itoa(mins)+" minutes (or ask admin to allow your IP)")
			return
		}
		switch err {
		case pairing.ErrInvalidFormat, pairing.ErrNotFound:
			msg := "invalid pairing key"
			if b, e := s.connectX().CheckIPBlocked(ip); e != nil {
				mins := int(cxadmin.RemainingBlock(b).Minutes() + 0.5)
				if mins < 1 {
					mins = 1
				}
				msg = "invalid pairing key — IP blocked for " + strconv.Itoa(mins) + " minutes"
			}
			fail(w, http.StatusUnauthorized, msg)
		case pairing.ErrExpired:
			fail(w, http.StatusGone, "pairing key expired")
		case pairing.ErrUsed:
			fail(w, http.StatusConflict, pairingUsedMessage(rec))
		default:
			fail(w, sshsecure.HTTPStatus(err), sshsecure.FormatError(err))
		}
		return
	}
	newDevice := false
	if inst, err := s.Store.GetInstance(rec.InstanceID); err == nil {
		zt := connectXZT(inst.Spec)
		denyPair := func(msg string) {
			chal.Status = sshsecure.StatusDenied
			_ = s.sshSecure().Repo.SaveChallenge(chal)
			fail(w, http.StatusForbidden, msg)
		}
		if inst.Spec.SSHLoginBlocked != nil && *inst.Spec.SSHLoginBlocked {
			denyPair("shell access is blocked for this VPS")
			return
		}
		if !zt.Commands.ShellAccess {
			denyPair("shell access is denied by Zero Trust policy")
			return
		}
		if !connectXScheduleAllowed(inst.Spec, time.Now().UTC()) {
			denyPair("access outside allowed schedule")
			return
		}
		if !connectXIPAllowed(inst.Spec, ip) {
			denyPair("source IP is not on the allowlist")
			return
		}
		country := connectXCountry(r)
		if !connectXGeoAllowed(inst.Spec, country) {
			denyPair("source country is not allowed")
			return
		}
		if zt.Auth.DeviceVerification == "required" && clientID == "" {
			denyPair("device verification required — set client_id")
			return
		}
		if clientID != "" {
			newDevice = !s.connectX().DeviceKnown(inst.ID, clientID)
		} else {
			newDevice = true
		}
		// New-device reauth: first OTP from admin is the approval; block only when
		// suspicious policy says block AND device id is missing while required above.
		if zt.Access.NewDeviceReauth && newDevice && zt.Network.SuspiciousAction == "block" && clientID == "" {
			denyPair("new device requires client_id for re-approval")
			return
		}
		_ = zt.Access.AdminApproval // always|risk: ConnectX OTP generation is the approval gate
	}
	detail := map[string]any{
		"pairing_id": rec.ID, "challenge_id": chal.ID, "source_ip": ip, "new_device": newDevice,
	}
	if clientID != "" {
		detail["client_id"] = clientID
	}
	if c := connectXCountry(r); c != "" {
		detail["country"] = c
	}
	s.audit(r, "connectx.pair.submit", rec.InstanceID, "pending", detail)
	instName, org, accountID := s.connectXTargetMeta(rec.InstanceID)
	msg := "OTP Verification Required — generate 8-digit OTP in FileVPS → ConnectX."
	if newDevice {
		msg = "New device — admin OTP approval required. Generate 8-digit OTP in FileVPS → ConnectX."
	}
	writeJSON(w, 202, map[string]any{
		"pairing_id": rec.ID, "challenge_id": chal.ID, "instance_id": rec.InstanceID,
		"instance_name": instName, "organization": org, "account_id": accountID,
		"status": "pending", "expires_at": chal.ExpiresAt, "new_device": newDevice,
		"message": msg,
	})
}

func (s *Server) connectXVerifyOTP(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ChallengeID   string `json:"challenge_id"`
		OTP           string `json:"otp"`
		AccessMinutes int    `json:"access_minutes"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&in); err != nil || in.ChallengeID == "" {
		fail(w, http.StatusBadRequest, "challenge_id and otp required")
		return
	}
	// Never log in.OTP
	sess, chal, err := s.sshSecure().VerifyAndAuthorize(in.ChallengeID, in.OTP, "")
	if err != nil {
		fail(w, sshsecure.HTTPStatus(err), sshsecure.FormatError(err))
		return
	}
	idleMin := 15
	maxDur := 0
	if inst, err := s.Store.GetInstance(chal.InstanceID); err == nil {
		zt := connectXZT(inst.Spec)
		idleMin = zt.Session.IdleMinutes
		maxDur = connectXHardExpiryMinutes(inst.Spec)
		if err := s.connectXZeroTrust(sess, inst); err != nil && (strings.Contains(err.Error(), "blocked") || strings.Contains(err.Error(), "schedule")) {
			_, _ = s.sshSecure().RevokeSession(sess.ID, "system", "policy_denied")
			fail(w, http.StatusForbidden, err.Error())
			return
		}
		if !connectXIPAllowed(inst.Spec, sess.SourceIP) {
			_, _ = s.sshSecure().RevokeSession(sess.ID, "system", "ip_not_allowed")
			fail(w, http.StatusForbidden, "source IP is not on the allowlist")
			return
		}
		if !connectXGeoAllowed(inst.Spec, connectXCountry(r)) {
			_, _ = s.sshSecure().RevokeSession(sess.ID, "system", "geo_denied")
			fail(w, http.StatusForbidden, "source country is not allowed")
			return
		}
		if zt.Session.SingleDevice {
			if active, err := s.sshSecure().Repo.ListSessions(inst.ID, []string{sshsecure.StatusActive}, 50); err == nil {
				for _, other := range active {
					if other.ID == sess.ID {
						continue
					}
					_, _ = s.sshSecure().RevokeSession(other.ID, "system", "single_device")
					s.closeRelaySession(other.RelaySessionID)
				}
			}
		}
		if err := s.connectXEnforceSessionCap(inst); err != nil {
			_, _ = s.sshSecure().RevokeSession(sess.ID, "system", "max_sessions")
			fail(w, http.StatusTooManyRequests, err.Error())
			return
		}
		if dev := connectXDeviceClientID(chal.Username, ""); dev != "" {
			s.connectX().RememberDevice(inst.ID, dev, sess.SourceIP)
		}
	}
	if in.AccessMinutes != 0 {
		idleMin = policy.NormalizeIdleMinutes(in.AccessMinutes)
	}
	if updated, err := s.sshSecure().ApplySessionWindows(sess.ID, idleMin, maxDur); err == nil {
		sess = updated
	}
	if prec, err := s.connectX().FindByChallenge(chal.InstanceID, chal.ID); err == nil {
		_ = s.connectX().MarkPairingUsed(prec.ID)
	}
	s.audit(r, "connectx.otp.verify", chal.InstanceID, "ok", map[string]any{
		"challenge_id": chal.ID, "session_id": sess.ID, "idle_minutes": idleMin,
	})
	instName, org, accountID := s.connectXTargetMeta(sess.InstanceID)
	writeJSON(w, 200, map[string]any{
		"session_id": sess.ID, "challenge_id": chal.ID, "instance_id": sess.InstanceID,
		"instance_name": instName, "organization": org, "account_id": accountID,
		"write_layer": sess.WriteLayer, "expires_at": sess.ExpiresAt, "idle_expires_at": sess.IdleExpiresAt,
		"idle_minutes": idleMin, "idle_seconds": idleMin * 60,
		"message": "OTP verified — enter the VPS system username and password to login.",
	})
}

func publicConnectXIPBlocks(list []cxadmin.IPBlock) []map[string]any {
	now := time.Now().UTC()
	rows := make([]map[string]any, 0, len(list))
	for _, b := range list {
		status := "watching"
		remain := ""
		if b.BlockedUntil.After(now) {
			status = "blocked"
			mins := int(time.Until(b.BlockedUntil).Minutes() + 0.5)
			if mins < 1 {
				mins = 1
			}
			remain = strconv.Itoa(mins) + "m"
		}
		rows = append(rows, map[string]any{
			"ip": b.IP, "instance_id": b.InstanceID, "failures": b.Failures, "strike": b.Strike,
			"blocked_until": b.BlockedUntil, "last_fail_at": b.LastFailAt, "status": status, "remaining": remain,
		})
	}
	return rows
}

func (s *Server) listConnectXIPBlocks(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	if _, err := s.Store.GetInstance(id); err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	writeJSON(w, 200, map[string]any{"ip_blocks": publicConnectXIPBlocks(s.connectX().ListBlockedIPs(id))})
}

func (s *Server) allowConnectXIP(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	p := principalFrom(r)
	if p.Role == "Read Only" || (!hasIAMPermission(p, "security:manage") && !hasIAMPermission(p, "instances:manage")) {
		fail(w, http.StatusForbidden, "permission denied")
		return
	}
	var in struct {
		IP string `json:"ip"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<10)).Decode(&in); err != nil || strings.TrimSpace(in.IP) == "" {
		fail(w, http.StatusBadRequest, "ip required")
		return
	}
	if _, err := s.Store.GetInstance(id); err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	ip := strings.TrimSpace(in.IP)
	ok := s.connectX().AllowIP(ip)
	s.audit(r, "connectx.ip.allow", id, "ok", map[string]any{"ip": ip, "cleared": ok})
	writeJSON(w, 200, map[string]any{"allowed": ip, "cleared": ok})
}

func (s *Server) connectXAuthorizeConnect(w http.ResponseWriter, r *http.Request) {
	var in struct {
		SessionID      string `json:"session_id"`
		RelaySessionID string `json:"relay_session_id"`
		RelayURL       string `json:"relay_url"`
		Username       string `json:"username"`
		Password       string `json:"password"`
		AccessMinutes  int    `json:"access_minutes"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&in); err != nil || in.SessionID == "" {
		fail(w, http.StatusBadRequest, "session_id required")
		return
	}
	sess, err := s.sshSecure().GetSession(in.SessionID)
	if err != nil {
		fail(w, http.StatusNotFound, "session not found")
		return
	}
	user := strings.TrimSpace(in.Username)
	pass := strings.TrimSpace(in.Password)
	if user == "" || pass == "" {
		fail(w, http.StatusUnauthorized, "enter VPS username and password to login")
		return
	}

	inst, err := s.Store.GetInstance(sess.InstanceID)
	if err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	if err := s.connectXZeroTrust(sess, inst); err != nil {
		fail(w, http.StatusForbidden, err.Error())
		return
	}
	zt := connectXZT(inst.Spec)
	if !zt.Session.SessionResume && strings.TrimSpace(sess.RelaySessionID) != "" {
		fail(w, http.StatusForbidden, "session resume is disabled — start a new ConnectX login")
		return
	}
	ip := clientIP(r)
	if !connectXIPAllowed(inst.Spec, ip) {
		fail(w, http.StatusForbidden, "source IP is not on the allowlist")
		return
	}
	if !connectXGeoAllowed(inst.Spec, connectXCountry(r)) {
		fail(w, http.StatusForbidden, "source country is not allowed")
		return
	}
	if connectXBindSourceIP(inst.Spec) {
		if sess.SourceIP != "" && ip != "" && sess.SourceIP != ip {
			fail(w, http.StatusForbidden, "source IP does not match OTP session")
			return
		}
	}
	if !zt.Commands.ShellAccess {
		fail(w, http.StatusForbidden, "shell access is denied by Zero Trust policy")
		return
	}
	if strings.EqualFold(user, "root") && !connectXRootLoginAllowed(inst.Spec) {
		fail(w, http.StatusForbidden, "root login is disabled for this VPS")
		return
	}
	if !connectXGuestAllowed(inst.Spec, user) {
		fail(w, http.StatusForbidden, "guest user is not on the allowlist")
		return
	}
	// Never log guest password. Idle-only session after successful login.
	_ = in.AccessMinutes
	if err := s.verifyGuestUserPassword(r, inst, user, pass); err != nil {
		var unavailable guestCheckUnavailable
		if errors.As(err, &unavailable) {
			fail(w, http.StatusServiceUnavailable, err.Error())
			return
		}
		left := s.cxLoginFails.fail(sess.ID)
		s.audit(r, "connectx.login.fail", sess.InstanceID, "denied", map[string]any{
			"session_id": sess.ID, "username": user, "source_ip": ip, "attempts_left": left,
		})
		if left == 0 {
			_, _ = s.sshSecure().RevokeSession(sess.ID, "system", "too many failed guest logins")
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error":          "too many failed logins — session closed; generate a new pairing key in FileVPS → ConnectX",
				"session_closed": true,
			})
			return
		}
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"error":         fmt.Sprintf("invalid username or password (%d attempts left)", left),
			"attempts_left": left,
		})
		return
	}
	s.cxLoginFails.clear(sess.ID)
	_ = s.sshSecure().TouchSession(sess.ID)

	clientRelay := strings.TrimSpace(in.RelayURL)
	if clientRelay == "" {
		clientRelay = strings.TrimSpace(r.Header.Get("X-Clofix-Relay-URL"))
	}
	if clientRelay == "" {
		clientRelay = envOr("CLOFIX_RELAY_URL", "http://127.0.0.1:8091")
	}
	relaySID := strings.TrimSpace(in.RelaySessionID)
	if relaySID == "" {
		fail(w, http.StatusBadRequest, "relay_session_id required")
		return
	}
	if inst.WorkerID == "" {
		fail(w, http.StatusConflict, "VPS has no worker")
		return
	}
	if err := s.bindRelaySession(relaySID, sess.ID, inst.ID, inst.Spec); err != nil {
		fail(w, http.StatusBadGateway, "relay policy bind failed: "+err.Error())
		return
	}
	if updated, err := s.sshSecure().BindRelaySession(sess.ID, relaySID); err == nil {
		sess = updated
	}
	// Worker (often Docker) reaches host-published relay via internal URL.
	workerRelay := envOr("CLOFIX_RELAY_URL_INTERNAL", "http://host.docker.internal:8091")
	workerSSH := connectXRelaySSHInternal()
	hostKey := connectXHostKey()
	clientSSH := connectXRelaySSHAdvertise()
	spec := inst.Spec
	_ = s.Store.QueueOp(inst.WorkerID, proto.Operation{
		ID:     sess.InstanceID + "/" + proto.ActionConnectXAttach + "/" + randHex(4),
		Action: proto.ActionConnectXAttach, InstanceID: sess.InstanceID, Spec: &spec,
		ConnectXRelayURL: workerRelay, ConnectXRelaySID: relaySID, ConnectXUsername: user,
		ConnectXRelaySSH: workerSSH, ConnectXHostKey: hostKey,
		Username: user,
	})
	auditDetail := map[string]any{
		"session_id": sess.ID, "relay_session_id": relaySID, "worker_id": inst.WorkerID, "username": user,
		"access_minutes": sess.AccessMinutes, "deny_profile": connectXDenyProfile(inst.Spec),
	}
	if zt.Files.AuditOps || zt.Audit.FileAudit {
		auditDetail["files_policy"] = map[string]any{
			"upload": zt.Files.UploadAllow, "download": zt.Files.DownloadAllow,
			"max_mb": zt.Files.MaxFileMB, "sensitive": zt.Files.SensitiveMode,
		}
	}
	s.audit(r, "connectx.connect", sess.InstanceID, "queued", auditDetail)
	instName, org, accountID := s.connectXTargetMeta(sess.InstanceID)
	writeJSON(w, 200, map[string]any{
		"session_id": sess.ID, "instance_id": sess.InstanceID, "authorized": true,
		"instance_name": instName, "organization": org, "account_id": accountID,
		"username": user, "transport": "SSH relay", "status": "Connected",
		"relay_url": clientRelay, "relay_ssh": clientSSH, "host_key": hostKey,
		"relay_session_id": relaySID,
		"access_minutes":   sess.AccessMinutes, "deny_profile": connectXDenyProfile(inst.Spec),
		"worker_attach": "queued", "expires_at": sess.ExpiresAt,
		"message": "Secure transport established.",
	})
}

func (s *Server) connectXCommandAudit(w http.ResponseWriter, r *http.Request) {
	want := strings.TrimSpace(envOr("CLOFIX_RELAY_CONTROL_TOKEN", ""))
	got := strings.TrimSpace(r.Header.Get("X-Clofix-Relay-Token"))
	if want == "" || got == "" || want != got {
		fail(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var in struct {
		InstanceID     string    `json:"instance_id"`
		SessionID      string    `json:"session_id"`
		RelaySessionID string    `json:"relay_session_id"`
		Command        string    `json:"command"`
		Denied         bool      `json:"denied"`
		At             time.Time `json:"at"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "invalid body")
		return
	}
	in.InstanceID = strings.TrimSpace(in.InstanceID)
	in.Command = strings.TrimSpace(in.Command)
	if in.InstanceID == "" || in.Command == "" {
		fail(w, http.StatusBadRequest, "instance_id and command required")
		return
	}
	inst, err := s.Store.GetInstance(in.InstanceID)
	if err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	if !connectXZT(inst.Spec).Audit.CommandAudit {
		writeJSON(w, 200, map[string]any{"ok": true, "ignored": true})
		return
	}
	result := "ok"
	if in.Denied {
		result = "denied"
	}
	_ = s.sshSecure().RecordCommandAudit(inst.AccountID, in.InstanceID, in.SessionID, result, map[string]any{
		"command": in.Command, "relay_session_id": in.RelaySessionID, "denied": in.Denied,
	})
	writeJSON(w, 200, map[string]any{"ok": true})
}
