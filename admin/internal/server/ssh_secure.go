package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/clofix/filevps/admin/internal/sshsecure"
	"github.com/clofix/filevps/worker/pkg/proto"
)

func (s *Server) ConfigureSSHSecure(repo sshsecure.Repository) {
	if repo == nil {
		repo = sshsecure.NewMemory()
	}
	s.SSHSecure = sshsecure.NewService(repo)
}

func (s *Server) sshSecure() *sshsecure.Service {
	if s.SSHSecure == nil {
		s.SSHSecure = sshsecure.NewService(sshsecure.NewMemory())
	}
	return s.SSHSecure
}

func (s *Server) sshSecureRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/instances/{id}/ssh-secure", s.auth(s.getSSHSecureStatus))
	mux.HandleFunc("GET /api/instances/{id}/ssh-secure/history", s.auth(s.getSSHSecureHistory))
	mux.HandleFunc("POST /api/instances/{id}/ssh-secure", s.auth(s.setSSHSecureEnabled))
	mux.HandleFunc("POST /api/instances/{id}/ssh-secure/otp", s.auth(s.generateSSHSecureOTP))
	mux.HandleFunc("POST /api/instances/{id}/ssh-secure/sessions/{sid}/revoke", s.auth(s.revokeSSHSecureSession))
}

func (s *Server) sshSecureWorkerRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/ssh-secure/challenges", s.workerCreateSSHChallenge)
	mux.HandleFunc("POST /v1/ssh-secure/verify", s.workerVerifySSHOTP)
	mux.HandleFunc("POST /v1/ssh-secure/sessions/{id}/touch", s.workerTouchSSHSession)
	mux.HandleFunc("GET /v1/ssh-secure/sessions/{id}", s.workerGetSSHSession)
	mux.HandleFunc("POST /v1/ssh-secure/sessions/{id}/revoke", s.workerRevokeSSHSession)
}

func sshSecureEnabled(spec proto.InstanceSpec) bool {
	return spec.SSHSecureAccess == nil || *spec.SSHSecureAccess
}

func (s *Server) getSSHSecureStatus(w http.ResponseWriter, r *http.Request) {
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
	bundle, err := s.sshSecure().InstanceStatus(id, sshSecureEnabled(inst.Spec))
	if err != nil {
		fail(w, http.StatusInternalServerError, "status unavailable")
		return
	}
	if keys, err := s.connectX().ListPairing(id); err == nil {
		bundle.ConnectXPairing = publicPairingList(keys)
	}
	cxCfg := connectXPublicClientConfig()
	writeJSON(w, 200, map[string]any{
		"instance_id": id,
		"connection": map[string]any{
			"host": "", "port": 0, "command": cxCfg["client_command"],
			"note": "ConnectX only — no public SSH. Copy pairing key, run clofix, then dashboard OTP.",
		},
		"status": bundle,
		"connectx": map[string]any{
			"pairing_keys":  bundle.ConnectXPairing,
			"client":        cxCfg["client_command"],
			"client_config": cxCfg,
			"usage":         cxCfg["usage"],
			"ip_blocks":     publicConnectXIPBlocks(s.connectX().ListBlockedIPs(id)),
		},
	})
}

func (s *Server) getSSHSecureHistory(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	if _, err := s.Store.GetInstance(id); err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	out, err := s.sshSecure().ListHistory(id, page, limit)
	if err != nil {
		fail(w, http.StatusInternalServerError, "history unavailable")
		return
	}
	writeJSON(w, 200, out)
}

func (s *Server) setSSHSecureEnabled(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apiInstanceID.MatchString(id) {
		fail(w, http.StatusBadRequest, "invalid instance id")
		return
	}
	var in struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, "invalid json")
		return
	}
	s.placeMu.Lock()
	defer s.placeMu.Unlock()
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	if !s.requireLiveWorker(w, inst.WorkerID) {
		return
	}
	flag := in.Enabled
	inst.Spec.SSHSecureAccess = &flag
	if err := s.Store.SaveInstance(inst); err != nil {
		fail(w, http.StatusInternalServerError, "save failed")
		return
	}
	spec := inst.Spec
	_ = s.Store.QueueOp(inst.WorkerID, proto.Operation{
		ID: id + "/" + proto.ActionUpdateSSHSecure + "/" + randHex(4),
		Action: proto.ActionUpdateSSHSecure, InstanceID: id, Spec: &spec,
	})
	s.audit(r, "instance.ssh_secure", id, "queued", map[string]any{"enabled": flag})
	writeJSON(w, http.StatusAccepted, map[string]any{"id": id, "enabled": flag})
}

func (s *Server) generateSSHSecureOTP(w http.ResponseWriter, r *http.Request) {
	setAuthSecurityHeaders(w)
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
	// Dashboard session already proves admin identity (auth middleware + cookie).
	// MFA is recommended under Profile but must not block SSH OTP issuance.
	sess, err := s.Store.GetSessionByHash(hashToken(sessionRaw(r)))
	if err != nil || sess.Expires.Before(time.Now().UTC()) {
		fail(w, http.StatusUnauthorized, "recent authentication required")
		return
	}
	var in struct {
		ChallengeID string `json:"challenge_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&in); err != nil || strings.TrimSpace(in.ChallengeID) == "" {
		fail(w, http.StatusBadRequest, "challenge_id required")
		return
	}
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	if !sshSecureEnabled(inst.Spec) {
		fail(w, http.StatusConflict, "secure SSH access is disabled for this VPS")
		return
	}
	otpMin, otpAttempts := 0, 0
	if chalPeek, err := s.sshSecure().Repo.GetChallenge(in.ChallengeID); err == nil && strings.EqualFold(chalPeek.AuthMethod, "connectx") {
		zt := connectXZT(inst.Spec)
		otpMin = zt.Auth.OTPExpiryMinutes
		otpAttempts = zt.Auth.OTPAttempts
		// Admin OTP issuance is the approval gate (admin_approval always|risk + new-device reauth).
		if dev := connectXDeviceClientID(chalPeek.Username, ""); dev != "" {
			s.connectX().AllowDevice(id, dev)
		}
	}
	code, chal, err := s.sshSecure().GenerateOTPWithPolicy(in.ChallengeID, p.UserID, inst.AccountID, id, otpMin, otpAttempts)
	if err != nil {
		fail(w, sshsecure.HTTPStatus(err), sshsecure.FormatError(err))
		return
	}
	s.audit(r, "instance.ssh_otp.generate", id, "ok", map[string]any{
		"challenge_id": chal.ID, "otp_expires_at": chal.OTPExpiresAt, // never log plaintext OTP
	})
	ttl := sshsecure.DefaultOTPTTL
	if chal.OTPExpiresAt != nil {
		ttl = time.Until(*chal.OTPExpiresAt)
		if ttl < 0 {
			ttl = 0
		}
	}
	writeJSON(w, 200, map[string]any{
		"otp": code, "challenge_id": chal.ID, "expires_in_seconds": int(ttl.Seconds()),
		"expires_at": chal.OTPExpiresAt, "username": chal.Username, "source_ip": chal.SourceIP,
	})
}

func sessionRaw(r *http.Request) string {
	if c, err := r.Cookie(sessionCookie); err == nil {
		return c.Value
	}
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return ""
}

func (s *Server) revokeSSHSecureSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sid := r.PathValue("sid")
	if !apiInstanceID.MatchString(id) || sid == "" {
		fail(w, http.StatusBadRequest, "invalid id")
		return
	}
	inst, err := s.Store.GetInstance(id)
	if err != nil {
		fail(w, http.StatusNotFound, "VPS not found")
		return
	}
	sess, err := s.sshSecure().GetSession(sid)
	if err != nil || sess.InstanceID != id {
		fail(w, http.StatusNotFound, "session not found")
		return
	}
	p := principalFrom(r)
	relaySID := strings.TrimSpace(sess.RelaySessionID)
	sess, err = s.sshSecure().RevokeSession(sid, p.UserID, "dashboard_revoke")
	if err != nil {
		fail(w, sshsecure.HTTPStatus(err), sshsecure.FormatError(err))
		return
	}
	// Emergency kill: drop live ConnectX relay tunnel immediately.
	s.closeRelaySession(relaySID)
	if inst.WorkerID != "" {
		spec := inst.Spec
		_ = s.Store.QueueOp(inst.WorkerID, proto.Operation{
			ID: id + "/" + proto.ActionRevokeSSHSession + "/" + randHex(4),
			Action: proto.ActionRevokeSSHSession, InstanceID: id, Spec: &spec,
			SSHSessionID: sid,
		})
	}
	s.audit(r, "instance.ssh_session.revoke", id, "ok", map[string]any{
		"session_id": sid, "relay_session_id": relaySID, "killed": relaySID != "",
	})
	writeJSON(w, 200, map[string]any{"session": sess, "relay_killed": relaySID != ""})
}

// ---- worker mTLS API ----

type workerSSHChallengeRequest struct {
	InstanceID     string `json:"instance_id"`
	Username       string `json:"username"`
	SourceIP       string `json:"source_ip"`
	KeyFingerprint string `json:"key_fingerprint"`
	AuthMethod     string `json:"auth_method"`
}

func (s *Server) workerCreateSSHChallenge(w http.ResponseWriter, r *http.Request) {
	workerID, err := s.databaseWorker(r)
	if err != nil {
		fail(w, 403, err.Error())
		return
	}
	var in workerSSHChallengeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&in); err != nil || !apiInstanceID.MatchString(in.InstanceID) {
		fail(w, 400, "invalid request")
		return
	}
	inst, err := s.Store.GetInstance(in.InstanceID)
	if err != nil || inst.WorkerID != workerID {
		fail(w, 404, "instance not found")
		return
	}
	if !sshSecureEnabled(inst.Spec) {
		fail(w, 409, "secure SSH disabled")
		return
	}
	if inst.Spec.SSHLoginBlocked != nil && *inst.Spec.SSHLoginBlocked {
		fail(w, 403, "ssh login blocked")
		return
	}
	chal, err := s.sshSecure().CreateChallenge(inst.AccountID, inst.ID, workerID, in.Username, in.SourceIP, in.KeyFingerprint, in.AuthMethod)
	if err != nil {
		fail(w, sshsecure.HTTPStatus(err), sshsecure.FormatError(err))
		return
	}
	writeJSON(w, 201, map[string]any{
		"challenge_id": chal.ID, "expires_at": chal.ExpiresAt, "status": chal.Status,
		"message": "Pending SSH OTP. Approve from CloFix Dashboard → VPS → Secure SSH Access.",
	})
}

type workerSSHVerifyRequest struct {
	ChallengeID string `json:"challenge_id"`
	OTP         string `json:"otp"`
}

func (s *Server) workerVerifySSHOTP(w http.ResponseWriter, r *http.Request) {
	workerID, err := s.databaseWorker(r)
	if err != nil {
		fail(w, 403, err.Error())
		return
	}
	var in workerSSHVerifyRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&in); err != nil || in.ChallengeID == "" {
		fail(w, 400, "invalid request")
		return
	}
	// Never log in.OTP
	sess, chal, err := s.sshSecure().VerifyAndAuthorize(in.ChallengeID, in.OTP, workerID)
	if err != nil {
		fail(w, sshsecure.HTTPStatus(err), sshsecure.FormatError(err))
		return
	}
	writeJSON(w, 200, map[string]any{
		"session_id": sess.ID, "challenge_id": chal.ID, "write_layer": sess.WriteLayer,
		"expires_at": sess.ExpiresAt, "idle_expires_at": sess.IdleExpiresAt,
		"username": sess.Username, "instance_id": sess.InstanceID,
	})
}

func (s *Server) workerGetSSHSession(w http.ResponseWriter, r *http.Request) {
	workerID, err := s.databaseWorker(r)
	if err != nil {
		fail(w, 403, err.Error())
		return
	}
	sess, err := s.sshSecure().GetSession(r.PathValue("id"))
	if err != nil || (sess.WorkerID != "" && sess.WorkerID != workerID) {
		fail(w, 404, "not found")
		return
	}
	writeJSON(w, 200, sess)
}

func (s *Server) workerTouchSSHSession(w http.ResponseWriter, r *http.Request) {
	workerID, err := s.databaseWorker(r)
	if err != nil {
		fail(w, 403, err.Error())
		return
	}
	sess, err := s.sshSecure().GetSession(r.PathValue("id"))
	if err != nil || (sess.WorkerID != "" && sess.WorkerID != workerID) {
		fail(w, 404, "not found")
		return
	}
	if err := s.sshSecure().TouchSession(sess.ID); err != nil {
		fail(w, sshsecure.HTTPStatus(err), sshsecure.FormatError(err))
		return
	}
	writeJSON(w, 200, map[string]string{"status": "ok"})
}

func (s *Server) workerRevokeSSHSession(w http.ResponseWriter, r *http.Request) {
	workerID, err := s.databaseWorker(r)
	if err != nil {
		fail(w, 403, err.Error())
		return
	}
	sess, err := s.sshSecure().GetSession(r.PathValue("id"))
	if err != nil || (sess.WorkerID != "" && sess.WorkerID != workerID) {
		fail(w, 404, "not found")
		return
	}
	sess, err = s.sshSecure().RevokeSession(sess.ID, "worker", "worker_revoke")
	if err != nil {
		fail(w, sshsecure.HTTPStatus(err), sshsecure.FormatError(err))
		return
	}
	writeJSON(w, 200, sess)
}
