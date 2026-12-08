package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/clofix/filevps/admin/internal/sshsecure"
	"github.com/clofix/filevps/admin/internal/store"
	"github.com/clofix/filevps/worker/pkg/proto"
)

func TestConnectXPairOTPSessionHTTP(t *testing.T) {
	t.Setenv("CLOFIX_CONNECTX_PEPPER", "http-cx-pepper")
	sshsecure.SetPepperForTest("http-ssh-pepper")

	st := store.NewMemory()
	inst := store.Instance{ID: "vps-cxhttp01", AccountID: "acct-1", Spec: proto.InstanceSpec{SSHPort: 2201}}
	if err := st.SaveInstance(inst); err != nil {
		t.Fatal(err)
	}
	s := &Server{Store: st}
	s.ConfigureSSHSecure(nil)
	s.ConfigureConnectX(nil)

	rec, err := s.connectX().IssuePairing(inst.AccountID, inst.ID)
	if err != nil {
		t.Fatal(err)
	}

	body, _ := json.Marshal(map[string]string{"key": rec.KeyDisplay, "client_id": "test"})
	req := httptest.NewRequest(http.MethodPost, "/v1/connectx/pair", bytes.NewReader(body))
	req.RemoteAddr = "198.51.100.7:44321"
	rr := httptest.NewRecorder()
	s.connectXSubmitPair(rr, req)
	if rr.Code != 202 {
		t.Fatalf("pair status %d body %s", rr.Code, rr.Body.String())
	}
	var pairResp map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &pairResp)
	chalID, _ := pairResp["challenge_id"].(string)
	if chalID == "" {
		t.Fatal("missing challenge")
	}

	code, _, err := s.sshSecure().GenerateOTP(chalID, "admin", inst.AccountID, inst.ID)
	if err != nil || len(code) != 8 {
		t.Fatalf("otp %q err %v", code, err)
	}

	otpBody, _ := json.Marshal(map[string]string{"challenge_id": chalID, "otp": code})
	req2 := httptest.NewRequest(http.MethodPost, "/v1/connectx/otp", bytes.NewReader(otpBody))
	rr2 := httptest.NewRecorder()
	s.connectXVerifyOTP(rr2, req2)
	if rr2.Code != 200 {
		t.Fatalf("otp status %d body %s", rr2.Code, rr2.Body.String())
	}
	var otpResp map[string]any
	_ = json.Unmarshal(rr2.Body.Bytes(), &otpResp)
	sid, _ := otpResp["session_id"].(string)
	if sid == "" {
		t.Fatal("no session")
	}

	status, err := s.sshSecure().InstanceStatus(inst.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range status.AdministrativeAccess {
		if row.ID == sid && row.Status == "active" {
			found = true
		}
	}
	if !found {
		t.Fatalf("session not on Secure SSH panel payload: %+v", status.AdministrativeAccess)
	}

	// Tenant isolation: other instance must not see this pairing
	other, _ := s.connectX().ListPairing("vps-other")
	if len(other) != 0 {
		t.Fatalf("leaked pairing to other instance: %+v", other)
	}
}
