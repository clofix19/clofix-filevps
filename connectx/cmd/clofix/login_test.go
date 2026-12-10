package main

import (
	"errors"
	"testing"
)

func TestLoginRetryable(t *testing.T) {
	retry := []string{
		"invalid username or password (4 attempts left)",
		"enter VPS username and password to login",
		"password check timed out; try again",
		"root login is disabled for this VPS",
		"guest user is not on the allowlist",
	}
	for _, m := range retry {
		if !loginRetryable(errors.New(m)) {
			t.Fatalf("%q should re-prompt", m)
		}
	}
	stop := []string{
		"too many failed logins — session closed; generate a new pairing key in FileVPS → ConnectX",
		"session not found",
		"access outside allowed schedule",
		"source IP does not match OTP session",
	}
	for _, m := range stop {
		if loginRetryable(errors.New(m)) {
			t.Fatalf("%q must not re-prompt", m)
		}
	}
}
