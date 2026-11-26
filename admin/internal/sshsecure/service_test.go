package sshsecure

import (
	"sync"
	"testing"
	"time"
)

func TestOTPGenerateHashMatch(t *testing.T) {
	SetPepperForTest("test-pepper-ssh-otp")
	code, hash, err := GenerateOTP()
	if err != nil {
		t.Fatal(err)
	}
	if len(code) != 6 || !MatchOTP(code, hash) {
		t.Fatalf("otp mismatch code=%q hash=%q", code, hash)
	}
	if MatchOTP("000000", hash) && code != "000000" {
		t.Fatal("wrong otp matched")
	}
}

func TestValidOTPAuthorizeOnce(t *testing.T) {
	SetPepperForTest("test-pepper-ssh-otp")
	svc := NewService(NewMemory())
	chal, err := svc.CreateChallenge("acct", "vps-1", "wrk-1", "root", "1.2.3.4", "SHA256:abc", "publickey")
	if err != nil {
		t.Fatal(err)
	}
	code, _, err := svc.GenerateOTP(chal.ID, "usr-admin", "acct", "vps-1")
	if err != nil {
		t.Fatal(err)
	}
	sess, _, err := svc.VerifyAndAuthorize(chal.ID, code, "wrk-1")
	if err != nil {
		t.Fatal(err)
	}
	if sess.Status != StatusActive || sess.WriteLayer != "authorized" {
		t.Fatalf("session: %+v", sess)
	}
	_, _, err = svc.VerifyAndAuthorize(chal.ID, code, "wrk-1")
	if err != ErrConsumed {
		t.Fatalf("reuse want ErrConsumed got %v", err)
	}
}

func TestInvalidExpiredOTP(t *testing.T) {
	SetPepperForTest("test-pepper-ssh-otp")
	svc := NewService(NewMemory())
	svc.Policy.OTPTTL = time.Millisecond
	chal, _ := svc.CreateChallenge("acct", "vps-1", "wrk-1", "root", "1.2.3.4", "", "password")
	code, _, err := svc.GenerateOTP(chal.ID, "usr-admin", "acct", "vps-1")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	_, out, err := svc.VerifyAndAuthorize(chal.ID, code, "wrk-1")
	if err != ErrExpired {
		t.Fatalf("want ErrExpired got %v", err)
	}
	if out.Status != StatusExpired {
		t.Fatalf("challenge status want expired got %q", out.Status)
	}
	st, err := svc.InstanceStatus("vps-1", true)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range st.AdministrativeAccess {
		if row.ID == chal.ID && row.Status == "Expired" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("Administrative sessions missing Expired row for %s: %+v", chal.ID, st.AdministrativeAccess)
	}
	for _, p := range st.Pending {
		if p.ID == chal.ID {
			t.Fatalf("expired OTP challenge must not stay Pending: %+v", p)
		}
	}
}

func TestOTPTTLSweepMarksExpired(t *testing.T) {
	SetPepperForTest("test-pepper-ssh-otp")
	svc := NewService(NewMemory())
	svc.Policy.OTPTTL = time.Millisecond
	chal, _ := svc.CreateChallenge("acct", "vps-1", "wrk-1", "root", "1.2.3.4", "", "publickey")
	if _, _, err := svc.GenerateOTP(chal.ID, "usr-admin", "acct", "vps-1"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	st, err := svc.InstanceStatus("vps-1", true)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range st.AdministrativeAccess {
		if row.ID == chal.ID && row.Status == "Expired" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("OTP TTL sweep should show Expired in Administrative sessions: %+v", st.AdministrativeAccess)
	}
	for _, row := range st.AdministrativeAccess {
		if row.ID == chal.ID && row.Status == "active" {
			t.Fatalf("expired OTP must not show Status active")
		}
	}
}

func TestCrossVPSOTPDenied(t *testing.T) {
	SetPepperForTest("test-pepper-ssh-otp")
	svc := NewService(NewMemory())
	chal, _ := svc.CreateChallenge("acct", "vps-1", "wrk-1", "root", "1.2.3.4", "", "publickey")
	_, _, err := svc.GenerateOTP(chal.ID, "usr-admin", "acct", "vps-2")
	if err != ErrDenied {
		t.Fatalf("want denied got %v", err)
	}
}

func TestConcurrentOTPConsume(t *testing.T) {
	SetPepperForTest("test-pepper-ssh-otp")
	svc := NewService(NewMemory())
	chal, _ := svc.CreateChallenge("acct", "vps-1", "wrk-1", "root", "1.2.3.4", "", "publickey")
	code, _, _ := svc.GenerateOTP(chal.ID, "usr-admin", "acct", "vps-1")
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, err := svc.VerifyAndAuthorize(chal.ID, code, "wrk-1")
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	ok, other := 0, 0
	for err := range results {
		if err == nil {
			ok++
		} else {
			other++
		}
	}
	if ok != 1 {
		t.Fatalf("expected exactly one success, got %d ok %d other", ok, other)
	}
}

func TestMaxAttempts(t *testing.T) {
	SetPepperForTest("test-pepper-ssh-otp")
	svc := NewService(NewMemory())
	svc.Policy.MaxAttempts = 3
	chal, _ := svc.CreateChallenge("acct", "vps-1", "wrk-1", "root", "1.2.3.4", "", "publickey")
	_, _, _ = svc.GenerateOTP(chal.ID, "usr-admin", "acct", "vps-1")
	for i := 0; i < 2; i++ {
		_, _, err := svc.VerifyAndAuthorize(chal.ID, "111111", "wrk-1")
		if err != ErrInvalidOTP {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	_, _, err := svc.VerifyAndAuthorize(chal.ID, "111111", "wrk-1")
	if err != ErrAttemptsExceed {
		t.Fatalf("want attempts exceeded got %v", err)
	}
}

func TestSessionRevoke(t *testing.T) {
	SetPepperForTest("test-pepper-ssh-otp")
	svc := NewService(NewMemory())
	chal, _ := svc.CreateChallenge("acct", "vps-1", "wrk-1", "root", "1.2.3.4", "", "publickey")
	code, _, _ := svc.GenerateOTP(chal.ID, "usr-admin", "acct", "vps-1")
	sess, _, _ := svc.VerifyAndAuthorize(chal.ID, code, "wrk-1")
	revoked, err := svc.RevokeSession(sess.ID, "usr-admin", "test")
	if err != nil || revoked.Status != StatusRevoked {
		t.Fatalf("revoke: %+v %v", revoked, err)
	}
}

func TestHistoryPaginationAndRetention(t *testing.T) {
	svc := NewService(NewMemory())
	now := time.Now().UTC()
	for i := 0; i < 45; i++ {
		_ = svc.Repo.AddEvent(AccessEvent{
			At: now.Add(-time.Duration(i) * time.Hour), AccountID: "acct", InstanceID: "vps-1",
			Actor: "usr", Action: "ssh.test", Result: "ok",
		})
	}
	_ = svc.Repo.AddEvent(AccessEvent{
		At: now.Add(-40 * 24 * time.Hour), AccountID: "acct", InstanceID: "vps-1",
		Actor: "usr", Action: "ssh.old", Result: "ok",
	})
	page1, err := svc.ListHistory("vps-1", 1, 20)
	if err != nil {
		t.Fatal(err)
	}
	if page1.Total != 45 || page1.Pages != 3 || len(page1.Events) != 20 {
		t.Fatalf("page1: total=%d pages=%d n=%d", page1.Total, page1.Pages, len(page1.Events))
	}
	page3, err := svc.ListHistory("vps-1", 3, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(page3.Events) != 5 {
		t.Fatalf("page3 n=%d", len(page3.Events))
	}
	left, _, err := svc.Repo.ListEventsPage("vps-1", time.Time{}, 1000, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 45 {
		t.Fatalf("old event not pruned, have %d", len(left))
	}
}
