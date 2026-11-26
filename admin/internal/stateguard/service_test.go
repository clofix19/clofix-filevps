package stateguard

import (
	"testing"
	"time"
)

func TestInitStatusDiff(t *testing.T) {
	svc := NewService(NewMemory())
	st, err := svc.Status("vps-1")
	if err != nil {
		t.Fatal(err)
	}
	if st.Settings.Lifecycle != LifeUninitialized {
		t.Fatalf("want UNINITIALIZED got %s", st.Settings.Lifecycle)
	}

	out, err := svc.Init("vps-1", "acct-1", "wrk-1", "admin@test")
	if err != nil {
		t.Fatal(err)
	}
	if out.Settings.Lifecycle != LifeReady {
		t.Fatalf("want READY got %s", out.Settings.Lifecycle)
	}
	if out.Repository == nil || out.Repository.LocalPath == "" {
		t.Fatalf("missing repository meta: %+v", out.Repository)
	}

	diff, err := svc.Diff("vps-1")
	if err != nil {
		t.Fatal(err)
	}
	if diff.Changes == nil {
		t.Fatal("changes should be empty slice not nil")
	}

	mode := ModeMonitor
	interval := 900
	out, err = svc.UpdateSettings("vps-1", "admin@test", nil, &mode, &interval)
	if err != nil {
		t.Fatal(err)
	}
	if out.Settings.Mode != ModeMonitor || out.Settings.IntervalSeconds != 900 {
		t.Fatalf("settings not updated: %+v", out.Settings)
	}

	err = svc.RecordWorkerCapture("vps-1", "wrk-1", DiffResult{
		Changes: []FileChange{{Path: "/etc/hostname", Status: "modified"}},
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	diff, _ = svc.Diff("vps-1")
	if len(diff.Changes) != 1 || diff.Changes[0].Path != "/etc/hostname" {
		t.Fatalf("diff not recorded: %+v", diff)
	}
}

func TestDiffBeforeInit(t *testing.T) {
	svc := NewService(NewMemory())
	_, err := svc.Diff("missing")
	if err != ErrNotReady {
		t.Fatalf("want ErrNotReady got %v", err)
	}
}

func TestCommitPushActivateHealRollback(t *testing.T) {
	repo := NewMemory()
	svc := NewService(repo)
	signer := NewMemorySigner(repo)
	if _, err := svc.Init("vps-1", "acct-1", "wrk-1", "admin"); err != nil {
		t.Fatal(err)
	}
	_ = svc.RecordWorkerCapture("vps-1", "wrk-1", DiffResult{
		Changes: []FileChange{{Path: "/etc/hostname", Status: "modified", NewHash: "abc"}},
	}, "")
	if err := RejectPlaintextSecrets([]FileChange{{Path: "/etc/hostname", Status: "added"}}); err != nil {
		t.Fatal(err)
	}
	if err := RejectPlaintextSecrets([]FileChange{{Path: "/root/.ssh/id_rsa", Status: "added"}}); err == nil {
		t.Fatal("expected secret reject")
	}
	c, err := svc.Commit(CommitRequest{InstanceID: "vps-1", Message: "baseline", Author: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	push, err := svc.Push("vps-1", c.ID, "admin", nil, "", signer)
	if err != nil {
		t.Fatal(err)
	}
	if push.Commit.Status != CommitSigned || push.Artifact.ContentHash == "" {
		t.Fatalf("push incomplete: %+v", push)
	}
	dep, err := svc.Activate("vps-1", c.ID, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if dep.Status != DeployActive {
		t.Fatalf("deploy: %+v", dep)
	}
	st, _ := svc.Status("vps-1")
	if st.Settings.Lifecycle != LifeActivating || st.Settings.CurrentCommitID != c.ID {
		t.Fatalf("status: %+v", st.Settings)
	}
	_ = svc.RecordVerify("vps-1", c.ID, 0, `{"result":"ok"}`, "")
	st, _ = svc.Status("vps-1")
	if st.Settings.Lifecycle != LifeProtected {
		t.Fatalf("after worker activate want PROTECTED got %s", st.Settings.Lifecycle)
	}
	_ = svc.RecordVerify("vps-1", c.ID, 2, `{"drift":2}`, "")
	st, _ = svc.Status("vps-1")
	if st.Integrity != "drift" {
		t.Fatalf("want drift got %s", st.Integrity)
	}
	mode := ModeAutoHeal
	_, _ = svc.UpdateSettings("vps-1", "admin", nil, &mode, nil)
	if _, err := svc.Heal("vps-1", "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Rollback("vps-1", c.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	st, _ = svc.Status("vps-1")
	if st.Settings.Lifecycle != LifeActivating && st.Settings.Lifecycle != LifeRollingBack {
		t.Fatalf("after rollback want ACTIVATING/ROLLING_BACK got %s", st.Settings.Lifecycle)
	}
	_ = svc.RecordVerify("vps-1", st.Settings.CurrentCommitID, 0, `{"result":"ok"}`, "")
	st, _ = svc.Status("vps-1")
	if st.Settings.Lifecycle != LifeProtected {
		t.Fatalf("after rollback worker want PROTECTED got %s", st.Settings.Lifecycle)
	}
}

func TestGuestCannotDisableViaQuarantineOnly(t *testing.T) {
	svc := NewService(NewMemory())
	_, _ = svc.Init("vps-1", "a", "w", "admin")
	st, err := svc.Quarantine("vps-1", "admin", "compromise")
	if err != nil {
		t.Fatal(err)
	}
	if st.Settings.Lifecycle != LifeQuarantined {
		t.Fatalf("got %s", st.Settings.Lifecycle)
	}
}

func TestAuditPagePaginationAndRetention(t *testing.T) {
	repo := NewMemory()
	svc := NewService(repo)
	_, _ = svc.Init("vps-1", "a", "w", "admin")
	now := time.Now().UTC()
	for i := 0; i < 20; i++ {
		_ = repo.AddAudit(AuditEvent{
			At: now.Add(-time.Duration(i) * time.Minute), AccountID: "a", InstanceID: "vps-1",
			Actor: "admin", Action: "stateguard.capture", Result: "ok",
		})
	}
	_ = repo.AddAudit(AuditEvent{
		At: now.Add(-40 * 24 * time.Hour), AccountID: "a", InstanceID: "vps-1",
		Actor: "admin", Action: "stateguard.old", Result: "ok",
	})
	page, err := svc.AuditPage("vps-1", 1, AuditPageSize)
	if err != nil {
		t.Fatal(err)
	}
	if page.Limit != AuditPageSize || page.RetentionDays != 30 {
		t.Fatalf("limit/retention: %+v", page)
	}
	// 20 captures + 1 init audit; 40-day-old row pruned.
	if page.Total != 21 {
		t.Fatalf("want total 21 after prune, got %d", page.Total)
	}
	if len(page.Events) != AuditPageSize {
		t.Fatalf("want %d events page 1, got %d", AuditPageSize, len(page.Events))
	}
	page2, err := svc.AuditPage("vps-1", 2, AuditPageSize)
	if err != nil {
		t.Fatal(err)
	}
	if len(page2.Events) != 6 || page2.Page != 2 || page2.Pages != 2 {
		t.Fatalf("page2: events=%d page=%d pages=%d", len(page2.Events), page2.Page, page2.Pages)
	}
}
