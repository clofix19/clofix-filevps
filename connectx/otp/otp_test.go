package otp_test

import (
	"testing"
	"time"

	"github.com/clofix/connectx/otp"
)

func TestGenerateVerify(t *testing.T) {
	pepper := "otp-pepper"
	code, hash, exp, err := otp.Generate(pepper)
	if err != nil {
		t.Fatal(err)
	}
	if len(code) != otp.Digits {
		t.Fatalf("digits %d code %q", len(code), code)
	}
	if !otp.Equal(pepper, code, hash) {
		t.Fatal("equal failed")
	}
	if otp.Equal(pepper, "00000000", hash) && code != "00000000" {
		t.Fatal("wrong code accepted")
	}
	if time.Until(exp) > otp.TTL || time.Until(exp) < otp.TTL-time.Second {
		t.Fatalf("ttl unexpected %v", exp)
	}
	if otp.MaxAttempts != 5 {
		t.Fatalf("attempts %d", otp.MaxAttempts)
	}
}
