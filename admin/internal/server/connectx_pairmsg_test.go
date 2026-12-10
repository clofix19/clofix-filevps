package server

import (
	"strings"
	"testing"
	"time"

	"github.com/clofix/connectx/pairing"
)

func TestPairingUsedMessage(t *testing.T) {
	at := time.Date(2026, 12, 9, 9, 57, 48, 0, time.UTC)
	used := pairingUsedMessage(pairing.Record{Status: "used", UsedAt: &at})
	if !strings.Contains(used, "already used at 2026-12-09 09:57 UTC") || !strings.Contains(used, "generate a new pairing key") {
		t.Fatalf("used message: %q", used)
	}
	pending := pairingUsedMessage(pairing.Record{Status: "pending", UsedAt: &at})
	if !strings.Contains(pending, "abandoned before OTP") {
		t.Fatalf("pending message: %q", pending)
	}
}
