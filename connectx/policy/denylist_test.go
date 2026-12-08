package policy

import "testing"

func TestDefaultsFromJSONNotEmpty(t *testing.T) {
	d := DefaultRules()
	if len(d) < 5 {
		t.Fatalf("expected defaults.json rules, got %d", len(d))
	}
}

func TestNewNeverInjectsDefaults(t *testing.T) {
	e := New(ProfileStrict, nil)
	if e.Enabled() || e.Denied("passwd") || e.Denied("reboot") {
		t.Fatal("engine must not hardcode defaults.json — only operator extras")
	}
	e2 := New(ProfileCustom, []string{"passwd"})
	if !e2.Denied("passwd") || e2.Denied("reboot") {
		t.Fatal("only supplied rules should match")
	}
}

func TestCustomEmptyNoRules(t *testing.T) {
	e := New(ProfileCustom, nil)
	if e.Enabled() {
		t.Fatal("empty custom must not inject hardcoded commands")
	}
}

func TestPlainCommandFromUI(t *testing.T) {
	e := New(ProfileCustom, []string{"passwd", "reboot"})
	if !e.Denied("sudo passwd root") {
		t.Fatal("plain UI command should match")
	}
}

func TestTabPrefixBlocksPasswd(t *testing.T) {
	e := New(ProfileCustom, []string{"passwd"})
	if !e.DeniedAfterCompletion("pass") {
		t.Fatal("pass + Tab toward passwd should deny on Enter")
	}
	e2 := New(ProfileCustom, []string{"curl", "dd"})
	if e2.DeniedAfterCompletion("apt update") {
		t.Fatal("apt update must not be blocked by curl/dd tab-prefix logic")
	}
}

func TestShellGlobNotRegex(t *testing.T) {
	e := New(ProfileCustom, []string{"rm -rf /*"})
	if e.Denied("apt update") {
		t.Fatal("rm -rf /* must not be compiled as unanchored regex that hits unrelated lines")
	}
	if !e.Denied("rm -rf /*") {
		t.Fatal("literal rm -rf /* should still deny")
	}
}

func TestDenyReason(t *testing.T) {
	e := New(ProfileCustom, []string{"reboot"})
	if got := e.DenyReason("sudo reboot now"); got != "reboot" {
		t.Fatalf("reason=%q", got)
	}
}

func TestOffDisabled(t *testing.T) {
	e := New(ProfileOff, nil)
	if e.Enabled() || e.Denied("passwd") {
		t.Fatal("off should allow all")
	}
}
