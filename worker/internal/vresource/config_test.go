package vresource

import (
	"os"
	"testing"
)

func TestEnabledDefaultFalse(t *testing.T) {
	os.Unsetenv(EnvEnabled)
	if Enabled() {
		t.Fatal("expected default false")
	}
}

func TestEnabledTrue(t *testing.T) {
	t.Setenv(EnvEnabled, "true")
	if !Enabled() {
		t.Fatal("expected true")
	}
	t.Setenv(EnvEnabled, "1")
	if !Enabled() {
		t.Fatal("expected 1 => true")
	}
}

func TestNormalizeForcesBuildGate(t *testing.T) {
	t.Setenv(EnvEnabled, "false")
	c := DefaultConfig()
	c.Enabled = true
	c.Normalize()
	if c.Enabled {
		t.Fatal("env false must force Enabled false")
	}
	t.Setenv(EnvEnabled, "true")
	c = DefaultConfig()
	c.Normalize()
	if !c.Enabled {
		t.Fatal("env true must enable")
	}
}
