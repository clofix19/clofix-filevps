package connectx_test

import (
	"testing"
	"time"

	"github.com/clofix/connectx/pairing"
	cxadmin "github.com/clofix/filevps/admin/internal/connectx"
	"github.com/clofix/filevps/admin/internal/sshsecure"
)

func TestIssueSubmitOTPFlow(t *testing.T) {
	t.Setenv("CLOFIX_CONNECTX_PEPPER", "test-cx-pepper")
	sshsecure.SetPepperForTest("test-ssh-pepper")

	ssh := sshsecure.NewService(sshsecure.NewMemory())
	svc := cxadmin.NewService(cxadmin.NewMemory(), ssh)

	rec, err := svc.IssuePairing("acct-1", "vps-abc123")
	if err != nil {
		t.Fatal(err)
	}
	if rec.KeyDisplay == "" || rec.Status != "unused" {
		t.Fatalf("%+v", rec)
	}
	shown, err := svc.RevealPairing("vps-abc123", rec.ID)
	if err != nil || shown.KeyDisplay != rec.KeyDisplay {
		t.Fatalf("reveal %v %+v", err, shown)
	}

	prec, chal, err := svc.SubmitPairing(rec.KeyDisplay, "203.0.113.9", "laptop")
	if err != nil {
		t.Fatal(err)
	}
	if prec.Status != "pending" || chal.AuthMethod != "connectx" || chal.MaxAttempts != 5 {
		t.Fatalf("pending=%+v chal=%+v", prec, chal)
	}

	code, _, err := ssh.GenerateOTP(chal.ID, "admin-1", "acct-1", "vps-abc123")
	if err != nil {
		t.Fatal(err)
	}
	if len(code) != 8 {
		t.Fatalf("want 8-digit otp got %q", code)
	}

	sess, _, err := ssh.VerifyAndAuthorize(chal.ID, code, "")
	if err != nil {
		t.Fatal(err)
	}
	if sess.Status != sshsecure.StatusActive {
		t.Fatalf("%+v", sess)
	}
	_ = svc.MarkPairingUsed(rec.ID)
}

func TestPairingOneTimeOnly(t *testing.T) {
	t.Setenv("CLOFIX_CONNECTX_PEPPER", "test-cx-pepper")
	sshsecure.SetPepperForTest("test-ssh-pepper")
	ssh := sshsecure.NewService(sshsecure.NewMemory())
	svc := cxadmin.NewService(cxadmin.NewMemory(), ssh)
	rec, err := svc.IssuePairing("", "vps-reuse")
	if err != nil {
		t.Fatal(err)
	}
	key := rec.KeyDisplay
	_, chal1, err := svc.SubmitPairing(key, "1.1.1.1", "a")
	if err != nil {
		t.Fatal(err)
	}
	if chal1.ID == "" {
		t.Fatal("expected challenge")
	}
	used, _, err := svc.SubmitPairing(key, "1.1.1.1", "b")
	if err != pairing.ErrUsed {
		t.Fatalf("second pair must fail with ErrUsed, got %v", err)
	}
	if used.Status != "pending" || used.UsedAt == nil {
		t.Fatalf("ErrUsed must return the consumed record, got %+v", used)
	}
	if exp := time.Until(rec.ExpiresAt); exp > 5*time.Minute+time.Second || exp < 4*time.Minute {
		t.Fatalf("pair TTL should be ~5m, expires_in=%v", exp)
	}
}

func TestDeleteAndExpireAutoDelete(t *testing.T) {
	t.Setenv("CLOFIX_CONNECTX_PEPPER", "test-cx-pepper")
	repo := cxadmin.NewMemory()
	svc := cxadmin.NewService(repo, sshsecure.NewService(sshsecure.NewMemory()))
	rec, err := svc.IssuePairing("", "vps-del")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.DeletePairing("vps-del", rec.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RevealPairing("vps-del", rec.ID); err == nil {
		t.Fatal("expected gone")
	}

	rec2, _ := svc.IssuePairing("", "vps-exp")
	rec2.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	_ = repo.Save(rec2)
	list, _ := svc.ListPairing("vps-exp")
	if len(list) != 0 {
		t.Fatalf("expired should auto-delete, got %d", len(list))
	}
}

func TestExpiredPairRejected(t *testing.T) {
	t.Setenv("CLOFIX_CONNECTX_PEPPER", "test-cx-pepper")
	ssh := sshsecure.NewService(sshsecure.NewMemory())
	repo := cxadmin.NewMemory()
	svc := cxadmin.NewService(repo, ssh)
	rec, err := svc.IssuePairing("", "vps-1")
	if err != nil {
		t.Fatal(err)
	}
	rec.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	rec.Status = "expired"
	_ = repo.Save(rec)
	_, _, err = svc.SubmitPairing(rec.KeyDisplay, "1.2.3.4", "")
	if err != pairing.ErrExpired && err != pairing.ErrNotFound {
		t.Fatalf("got %v", err)
	}
}

func TestWrongOTPLockout(t *testing.T) {
	t.Setenv("CLOFIX_CONNECTX_PEPPER", "test-cx-pepper")
	sshsecure.SetPepperForTest("test-ssh-pepper")
	ssh := sshsecure.NewService(sshsecure.NewMemory())
	svc := cxadmin.NewService(cxadmin.NewMemory(), ssh)
	rec, _ := svc.IssuePairing("", "vps-lock")
	_, chal, err := svc.SubmitPairing(rec.KeyDisplay, "9.9.9.9", "")
	if err != nil {
		t.Fatal(err)
	}
	code, _, err := ssh.GenerateOTP(chal.ID, "admin", "", "vps-lock")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		_, _, err = ssh.VerifyAndAuthorize(chal.ID, "00000000", "")
		if err == nil {
			t.Fatal("expected failure")
		}
	}
	_, _, err = ssh.VerifyAndAuthorize(chal.ID, code, "")
	if err == nil {
		t.Fatal("expected lockout after 5 bad attempts")
	}
}
